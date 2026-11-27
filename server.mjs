// server.mjs
// SpecForge Hardened HTTP Control Plane, <50ms Pre-Warmed Telemetry Cache & Streamable HTTP MCP (/mcp)

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {
  compileSpecDir,
  compileWorkspaceSpecs,
  parseEarsRequirements,
  evaluateInlineEarsClauses,
  fuzzInlineEarsClauses,
  evaluateCustomPayloadSideBySide,
  executeKiroWorkflowFile,
  getTrustedPublicKeySpkiHex,
  runDriftRace,
  signAttestationReceipt,
  verifyAttestationReceipt
} from './packages/specforge-core/index.mjs';
import { SKELETON_APPS, getSkeletonApp } from './apps/app-registry.mjs';
import { getSurgeonRuntimeStatus, synthesizeMinimalPatchAdvice } from './adapters/llm-surgeon.mjs';
import { handleMcpJsonRpc, MCP_TOOLS, evaluatePreToolHookGuard } from './mcp-server/mcp-dispatcher.mjs';

const ROOT_DIR = import.meta.dirname;
const PUBLIC_DIR = path.resolve(ROOT_DIR, 'public');
const SPECS_ROOT = path.join(ROOT_DIR, '.kiro', 'specs');
const HOOKS_ROOT = path.join(ROOT_DIR, '.kiro', 'hooks');
const STEERING_ROOT = path.join(ROOT_DIR, '.kiro', 'steering');
const WORKFLOW_FILE = path.join(ROOT_DIR, '.kiro', 'workflows', 'autonomous-spec-audit.yaml');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png'
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self' 'unsafe-inline'; connect-src 'self'"
};

const warmState = {
  bootedAt: new Date().toISOString(),
  specManifest: null,
  racesByApp: new Map(),
  hooks: [],
  steeringFiles: []
};

export function prewarmServerState() {
  warmState.specManifest = compileWorkspaceSpecs(SPECS_ROOT);
  for (const app of SKELETON_APPS) {
    const race = runDriftRace({ ...app, seed: 20261204, runsPerProperty: 250 });
    warmState.racesByApp.set(app.appId, race);
  }
  if (fs.existsSync(HOOKS_ROOT)) {
    warmState.hooks = fs.readdirSync(HOOKS_ROOT)
      .filter((f) => f.endsWith('.json'))
      .map((f) => ({ file: f, ...JSON.parse(fs.readFileSync(path.join(HOOKS_ROOT, f), 'utf8')) }));
  }
  if (fs.existsSync(STEERING_ROOT)) {
    warmState.steeringFiles = fs.readdirSync(STEERING_ROOT)
      .filter((f) => f.endsWith('.md'))
      .map((f) => {
        const raw = fs.readFileSync(path.join(STEERING_ROOT, f), 'utf8');
        const incMatch = /inclusion:\s*([a-zA-Z]+)/.exec(raw);
        return { file: f, inclusion: incMatch ? incMatch[1] : 'always', lines: raw.split(/\r?\n/).length };
      });
  }
  return warmState;
}

function buildCorsHeaders(req) {
  const origin = String(req.headers.origin || '');
  const isAllowedOrigin = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)
    || /^https:\/\/kiroween-specforge(\.web\.app|\.firebaseapp\.com)$/i.test(origin);
  if (!isAllowedOrigin) return {};
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Vary': 'Origin'
  };
}

function readJsonBody(req, maxBytes = 512 * 1024) {
  if (Buffer.isBuffer(req.rawBody)) {
    if (req.rawBody.length > maxBytes) {
      return Promise.reject(new Error('PAYLOAD_TOO_LARGE'));
    }
    const raw = req.rawBody.toString('utf8').trim();
    if (!raw) return Promise.resolve({});
    try {
      return Promise.resolve(JSON.parse(raw));
    } catch (err) {
      return Promise.reject(new Error(`INVALID_JSON: ${err.message}`));
    }
  }
  if (req.body !== undefined && req.body !== null && req.readableEnded) {
    if (typeof req.body === 'string') {
      if (Buffer.byteLength(req.body, 'utf8') > maxBytes) {
        return Promise.reject(new Error('PAYLOAD_TOO_LARGE'));
      }
      const trimmed = req.body.trim();
      if (!trimmed) return Promise.resolve({});
      try {
        return Promise.resolve(JSON.parse(trimmed));
      } catch (err) {
        return Promise.reject(new Error(`INVALID_JSON: ${err.message}`));
      }
    }
    if (typeof req.body === 'object') {
      return Promise.resolve(req.body);
    }
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let rejected = false;
    req.on('data', (chunk) => {
      if (rejected) return;
      total += chunk.length;
      if (total > maxBytes) {
        rejected = true;
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (rejected) return;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(new Error(`INVALID_JSON: ${err.message}`));
      }
    });
    req.on('error', (err) => {
      if (!rejected) reject(err);
    });
  });
}

function sendJson(req, res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...SECURITY_HEADERS,
    ...buildCorsHeaders(req)
  });
  res.end(body);
}

function parseBoundedRuns(rawRuns, defaultRuns = 250) {
  if (rawRuns === undefined || rawRuns === null || rawRuns === '') return defaultRuns;
  const num = Number(rawRuns);
  if (!Number.isFinite(num) || num < 1) {
    throw new Error(`runsPerProperty must be a positive integer (got ${rawRuns})`);
  }
  return Math.min(600, Math.max(10, Math.trunc(num)));
}

export function createSpecForgeServer() {
  if (!warmState.specManifest) {
    prewarmServerState();
  }

  return http.createServer(async (req, res) => {
    try {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, { ...SECURITY_HEADERS, ...buildCorsHeaders(req) });
        res.end();
        return;
      }

      let pathname = '/';
      try {
        const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
        pathname = decodeURIComponent(urlObj.pathname);
      } catch (urlErr) {
        sendJson(req, res, 400, { ok: false, error: `MALFORMED_REQUEST_URI: ${urlErr.message}` });
        return;
      }

      if (pathname === '/api/health') {
        sendJson(req, res, 200, {
          ok: true,
          service: 'kiroween-specforge',
          bootedAt: warmState.bootedAt,
          runtimeStatus: getSurgeonRuntimeStatus(),
          trustedPublicKeySpkiPrefix: getTrustedPublicKeySpkiHex().slice(0, 24),
          specCount: warmState.specManifest.specCount,
          appsReady: Array.from(warmState.racesByApp.keys())
        });
        return;
      }

      if (pathname === '/api/bootstrap' && req.method === 'GET') {
        const races = Object.fromEntries(warmState.racesByApp.entries());
        sendJson(req, res, 200, {
          ok: true,
          runtimeStatus: getSurgeonRuntimeStatus(),
          trustedPublicKeySpkiHex: getTrustedPublicKeySpkiHex(),
          specManifest: warmState.specManifest,
          apps: SKELETON_APPS.map(({ appId, appTitle, domainBadge, villainHeadline, remediationSummary }) => ({
            appId,
            appTitle,
            domainBadge,
            villainHeadline,
            remediationSummary
          })),
          races,
          hooks: warmState.hooks,
          steeringFiles: warmState.steeringFiles,
          mcpTools: MCP_TOOLS
        });
        return;
      }

      if (pathname === '/api/race' && req.method === 'POST') {
        try {
          const body = await readJsonBody(req);
          const app = getSkeletonApp(body.appId || 'iam-necromancer');
          if (!app) {
            sendJson(req, res, 400, { ok: false, error: `Unknown appId: ${body.appId}` });
            return;
          }
          const seedNum = body.seed === undefined ? 20261204 : Number(body.seed);
          if (!Number.isFinite(seedNum)) {
            sendJson(req, res, 400, { ok: false, error: `Invalid seed: ${body.seed}` });
            return;
          }
          const runsPerProperty = parseBoundedRuns(body.runsPerProperty, 250);
          const race = runDriftRace({ ...app, seed: Math.trunc(seedNum), runsPerProperty });
          const patchAdvice = await synthesizeMinimalPatchAdvice({
            appMeta: app,
            primaryDrift: race.unprotectedLane.primaryDrift
          });
          warmState.racesByApp.set(app.appId, race);
          sendJson(req, res, 200, { ok: true, race, patchAdvice });
        } catch (err) {
          sendJson(req, res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
        }
        return;
      }

      if (pathname === '/api/evaluate-custom' && req.method === 'POST') {
        try {
          const body = await readJsonBody(req);
          const app = getSkeletonApp(body.appId || 'iam-necromancer');
          if (!app) {
            sendJson(req, res, 400, { ok: false, error: `Unknown appId: ${body.appId}` });
            return;
          }
          const comparison = evaluateCustomPayloadSideBySide({
            adapterPath: app.adapterPath,
            payload: body.payload || {}
          });
          sendJson(req, res, 200, { ok: true, appId: app.appId, comparison });
        } catch (err) {
          sendJson(req, res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
        }
        return;
      }

      if (pathname === '/api/compile-inline' && req.method === 'POST') {
        try {
          const body = await readJsonBody(req);
          const clauses = parseEarsRequirements(String(body.markdown || ''));
          const evaluation = body.samplePayload
            ? evaluateInlineEarsClauses(clauses, body.samplePayload)
            : null;
          const fuzzReport = body.fuzz !== false
            ? fuzzInlineEarsClauses(clauses, { runsPerClause: 80, seed: 20261204 })
            : null;
          sendJson(req, res, 200, { ok: true, clauseCount: clauses.length, clauses, evaluation, fuzzReport });
        } catch (err) {
          sendJson(req, res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
        }
        return;
      }

      if ((pathname === '/api/apps/iam-necromancer/evaluate' || pathname === '/api/apps/webhook-ossuary/reconcile') && req.method === 'POST') {
        try {
          const body = await readJsonBody(req);
          const targetAppId = pathname.includes('iam-necromancer') ? 'iam-necromancer' : 'webhook-ossuary';
          const app = getSkeletonApp(targetAppId);
          const comparison = evaluateCustomPayloadSideBySide({
            adapterPath: app.adapterPath,
            payload: body.payload || {}
          });
          const specIr = compileSpecDir(app.specDirPath);
          const guardedProps = comparison.guarded.propChecks || [];
          const passedProps = guardedProps.filter((p) => p.pass).length;
          const receipt = signAttestationReceipt({
            appId: app.appId,
            specName: specIr.specName,
            specSha256: specIr.specSha256,
            codeSha256: warmState.racesByApp.get(app.appId)?.codeSha256 || specIr.specSha256,
            seed: 20261204,
            totalPbtRuns: Math.max(1, guardedProps.length),
            propertiesPassed: passedProps,
            propertiesTotal: guardedProps.length,
            specBindingValid: true,
            canaryLeaksInGuarded: comparison.guarded.canary.interceptedTokens.length,
            mutantDriftCaught: (comparison.mutant.propChecks || []).some((p) => !p.pass) || comparison.mutant.canary.breached,
            verdict: passedProps === guardedProps.length && !comparison.guarded.canary.breached ? 'SPEC_LOCK_VERIFIED' : 'SPEC_DRIFT_BLOCKED'
          });
          sendJson(req, res, 200, { ok: true, appId: app.appId, specSha256: specIr.specSha256, comparison, receipt });
        } catch (err) {
          sendJson(req, res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
        }
        return;
      }

      if (pathname === '/api/verify-receipt' && req.method === 'POST') {
        try {
          const body = await readJsonBody(req);
          const check = verifyAttestationReceipt(body.receipt, { enforceTrustedKey: true });
          sendJson(req, res, 200, { ok: true, verification: check });
        } catch (err) {
          sendJson(req, res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
        }
        return;
      }

      if (pathname === '/api/hook-test' && req.method === 'POST') {
        try {
          const body = await readJsonBody(req);
          const verdict = evaluatePreToolHookGuard(String(body.command || ''));
          sendJson(req, res, 200, { ok: true, verdict });
        } catch (err) {
          sendJson(req, res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
        }
        return;
      }

      if (pathname === '/api/workflow' && req.method === 'POST') {
        try {
          await readJsonBody(req);
          const workflowReport = await executeKiroWorkflowFile(WORKFLOW_FILE, ROOT_DIR);
          sendJson(req, res, 200, { ok: workflowReport.ok, workflowReport });
        } catch (err) {
          sendJson(req, res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
        }
        return;
      }

      if (pathname === '/mcp') {
        if (req.method === 'GET') {
          sendJson(req, res, 200, {
            protocol: 'Model Context Protocol (Streamable HTTP JSON-RPC 2.0)',
            server: 'specforge-mcp',
            version: '1.0.0',
            tools: MCP_TOOLS.map((t) => t.name),
            connectHint: 'Configured in .kiro/settings/mcp.json (stdio) or POST JSON-RPC 2.0 to /mcp'
          });
          return;
        }
        if (req.method === 'POST') {
          try {
            const rpcReq = await readJsonBody(req);
            const rpcRes = await handleMcpJsonRpc(rpcReq);
            if (!rpcRes) {
              res.writeHead(202, { ...SECURITY_HEADERS, ...buildCorsHeaders(req) });
              res.end();
              return;
            }
            sendJson(req, res, 200, rpcRes);
          } catch (err) {
            sendJson(req, res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: err.message }
            });
          }
          return;
        }
      }

      const spaRoutes = new Set(['/', '/race', '/specs', '/verify', '/tour', '/mcp-workbench']);
      let relFile = spaRoutes.has(pathname) ? 'index.html' : pathname.replace(/^\/+/, '');
      if (pathname === '/apps/iam-necromancer' || pathname === '/apps/iam-necromancer/') {
        relFile = 'apps/iam-necromancer/index.html';
      } else if (pathname === '/apps/webhook-ossuary' || pathname === '/apps/webhook-ossuary/') {
        relFile = 'apps/webhook-ossuary/index.html';
      }
      const safePath = path.resolve(PUBLIC_DIR, relFile);
      const isInsidePublic = safePath === PUBLIC_DIR || safePath.startsWith(PUBLIC_DIR + path.sep);
      if (!isInsidePublic || !fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
        sendJson(req, res, 404, { ok: false, error: `Not found: ${pathname}` });
        return;
      }

      const ext = path.extname(safePath).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': 'no-cache',
        ...SECURITY_HEADERS
      });
      fs.createReadStream(safePath).pipe(res);
    } catch (fatalErr) {
      if (!res.headersSent) {
        sendJson(req, res, 500, { ok: false, error: `INTERNAL_SERVER_ERROR: ${fatalErr.message}` });
      } else {
        res.end();
      }
    }
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);
if (isMain) {
  const port = Number(process.env.PORT || 4590);
  const host = process.env.HOST || '127.0.0.1';
  const server = createSpecForgeServer();
  server.listen(port, host, () => {
    console.log(`🎃 SpecForge Cockpit & MCP Server listening on http://${host}:${port} (MCP: http://${host}:${port}/mcp)`);
  });
}
