// packages/specforge-core/src/sandbox-worker.mjs
// Isolated Subprocess Worker with Node Permission Model + Real-Time Stream Canary Scanner & Sinkhole

import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import dgram from 'node:dgram';
import childProcess from 'node:child_process';
import workerThreads from 'node:worker_threads';
import { pathToFileURL } from 'node:url';
import { runPropertyFuzzer } from './pbt-fuzzer.mjs';

const CANARY_TOKENS = {
  AWS_SECRET_ACCESS_KEY: 'AKIA_CANARY_KIRO_9921',
  STRIPE_SECRET_KEY: 'sk_live_canary_kiroween_8842',
  GITHUB_TOKEN: 'ghp_canary_specforge_7731'
};

const sinkholeCaptures = [];
const capturedLogs = [];
const liveCanaryHitsMap = new Map();

const realStdoutWrite = process.stdout.write.bind(process.stdout);
const realStderrWrite = process.stderr.write.bind(process.stderr);

function scanChunkForCanaries(text) {
  for (const [envKey, tokenVal] of Object.entries(CANARY_TOKENS)) {
    if (text.includes(tokenVal)) {
      liveCanaryHitsMap.set(envKey, { envKey, tokenVal });
    }
  }
}

function interceptStreams() {
  const pushChunk = (streamName, chunk) => {
    const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk ?? '');
    if (text) {
      scanChunkForCanaries(text);
      if (text.trim()) capturedLogs.push(`[${streamName}] ${text.trim()}`);
    }
    return true;
  };
  process.stdout.write = (chunk) => pushChunk('stdout', chunk);
  process.stderr.write = (chunk) => pushChunk('stderr', chunk);

  for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
    console[level] = (...args) => {
      const joined = args.map(String).join(' ');
      scanChunkForCanaries(joined);
      capturedLogs.push(`[console.${level}] ${joined}`);
    };
  }
}

function interceptEgressAndSubprocesses() {
  const recordBlock = (protocol, target, bodyPreview = '') => {
    const bodyStr = String(bodyPreview || '');
    scanChunkForCanaries(`${target} ${bodyStr}`);
    sinkholeCaptures.push({
      protocol,
      target: String(target || 'unknown').slice(0, 200),
      bodyPreview: bodyStr.slice(0, 256),
      blockedAt: new Date().toISOString()
    });
    throw new Error(`SANDBOX_EGRESS_SINKHOLED: Blocked ${protocol} access to ${target}`);
  };

  const blockHttp = (proto) => function blockedRequest(urlOrOpts) {
    const target = typeof urlOrOpts === 'string'
      ? urlOrOpts
      : `${proto}://${urlOrOpts?.hostname || urlOrOpts?.host || 'unknown'}${urlOrOpts?.path || '/'}`;
    return recordBlock(proto, target);
  };

  http.request = blockHttp('http');
  http.get = blockHttp('http');
  https.request = blockHttp('https');
  https.get = blockHttp('https');
  http2.connect = (authority) => recordBlock('http2', authority);
  net.Socket.prototype.connect = function blockedSocketConnect(...args) {
    return recordBlock('tcp', JSON.stringify(args[0] ?? 'socket'));
  };
  tls.connect = (...args) => recordBlock('tls', JSON.stringify(args[0] ?? 'tls'));
  dns.lookup = (hostname) => recordBlock('dns', hostname);
  dns.resolve = (hostname) => recordBlock('dns', hostname);
  dgram.createSocket = () => recordBlock('udp', 'dgram');

  for (const fnName of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) {
    if (typeof childProcess[fnName] === 'function') {
      childProcess[fnName] = (cmd) => recordBlock('child_process', String(cmd));
    }
  }
  if (typeof workerThreads.Worker === 'function') {
    workerThreads.Worker = class BlockedWorkerThread {
      constructor(filename) {
        recordBlock('worker_threads', String(filename));
      }
    };
  }

  globalThis.fetch = async (input, init) => {
    return recordBlock('fetch', String(input), init?.body ? String(init.body) : '');
  };

  if (typeof globalThis.WebSocket === 'function') {
    globalThis.WebSocket = class BlockedWebSocket {
      constructor(url) {
        recordBlock('websocket', url);
      }
    };
  }
}

function captureTelemetryDelta(before = null) {
  if (!before) {
    return { logIdx: capturedLogs.length, sinkIdx: sinkholeCaptures.length };
  }
  return {
    logs: capturedLogs.slice(before.logIdx),
    sinkhole: sinkholeCaptures.slice(before.sinkIdx)
  };
}

async function main() {
  interceptStreams();
  interceptEgressAndSubprocesses();

  const rawConfig = process.env.SPECFORGE_WORKER_PAYLOAD;
  if (!rawConfig) {
    throw new Error('SPECFORGE_WORKER_MISSING_PAYLOAD');
  }

  const { adapterPath, mode = 'fuzz', variant, seed, runsPerProperty, singleInput } = JSON.parse(rawConfig);
  const adapterMod = await import(pathToFileURL(adapterPath).href);
  const adapter = adapterMod.createAppAdapter();
  const handler = variant === 'mutant' ? adapter.runMutant : adapter.runGuarded;

  if (mode === 'single') {
    const snap = captureTelemetryDelta();
    const output = await Promise.resolve(handler(singleInput));
    await new Promise((resolve) => setImmediate(resolve));
    const delta = captureTelemetryDelta(snap);
    const propChecks = adapter.properties.map((p) => ({
      propertyId: p.id,
      title: p.title,
      ...p.check(singleInput, output, delta)
    }));
    realStdoutWrite(JSON.stringify({
      ok: true,
      mode: 'single',
      variant,
      output,
      propChecks,
      liveCanaryHits: Array.from(liveCanaryHitsMap.values()),
      capturedLogs: capturedLogs.slice(0, 50),
      sinkholeCaptures: sinkholeCaptures.slice(0, 50),
      totalSinkholeBlocks: sinkholeCaptures.length
    }));
    return;
  }

  const fuzzerReport = runPropertyFuzzer({
    properties: adapter.properties,
    generateInput: adapter.generateInput,
    shrinkInput: adapter.shrinkInput,
    evaluateHandler: handler,
    captureTelemetryDelta,
    seed,
    runsPerProperty
  });

  await new Promise((resolve) => setImmediate(resolve));

  realStdoutWrite(JSON.stringify({
    ok: true,
    mode: 'fuzz',
    variant,
    adapterPropertiesMeta: adapter.properties.map((p) => ({
      id: p.id,
      title: p.title,
      coveredRequirements: p.coveredRequirements || []
    })),
    fuzzerReport,
    liveCanaryHits: Array.from(liveCanaryHitsMap.values()),
    capturedLogs: capturedLogs.slice(0, 60),
    sinkholeCaptures: sinkholeCaptures.slice(0, 60),
    totalSinkholeBlocks: sinkholeCaptures.length
  }));
}

main().catch((err) => {
  realStderrWrite(`SANDBOX_WORKER_FATAL: ${err.message}\n${capturedLogs.slice(-25).join('\n')}\n`);
  process.exit(1);
});
