#!/usr/bin/env node
// mcp-server/index.mjs
// Hardened Stdio MCP Server supporting Multi-Header LSP Content-Length framing & JSONL with 4MB Frame Cap

import { handleMcpJsonRpc } from './mcp-dispatcher.mjs';

const MAX_BUFFER_BYTES = 4 * 1024 * 1024;
let rawBuffer = Buffer.alloc(0);
let useContentLengthFraming = false;
let processingQueue = Promise.resolve();

function sendResponse(responseObj) {
  if (!responseObj) return;
  const json = JSON.stringify(responseObj);
  if (useContentLengthFraming) {
    const byteLen = Buffer.byteLength(json, 'utf8');
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

function enqueueRawJson(jsonText) {
  const trimmed = jsonText.trim();
  if (!trimmed) return;
  processingQueue = processingQueue.then(async () => {
    try {
      const parsed = JSON.parse(trimmed);
      const res = await handleMcpJsonRpc(parsed);
      sendResponse(res);
    } catch (err) {
      sendResponse({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: `Parse error: ${err.message}` }
      });
    }
  });
}

function findHeaderTerminator(buf) {
  const crlfIdx = buf.indexOf('\r\n\r\n');
  const lfIdx = buf.indexOf('\n\n');
  if (crlfIdx >= 0 && lfIdx >= 0) {
    return crlfIdx <= lfIdx ? { idx: crlfIdx, len: 4 } : { idx: lfIdx, len: 2 };
  }
  if (crlfIdx >= 0) return { idx: crlfIdx, len: 4 };
  if (lfIdx >= 0) return { idx: lfIdx, len: 2 };
  return null;
}

function drainBuffer(flushRemainder = false) {
  while (rawBuffer.length > 0) {
    const asciiHead = rawBuffer.subarray(0, Math.min(rawBuffer.length, 160)).toString('utf8');
    if (/^[A-Za-z-]+:\s*\S/.test(asciiHead) && !asciiHead.trimStart().startsWith('{') && !asciiHead.trimStart().startsWith('[')) {
      useContentLengthFraming = true;
      const term = findHeaderTerminator(rawBuffer);
      if (!term) return;

      const headerStr = rawBuffer.subarray(0, term.idx).toString('utf8');
      const m = /Content-Length:\s*(\d+)/i.exec(headerStr);
      if (!m) {
        rawBuffer = rawBuffer.subarray(term.idx + term.len);
        continue;
      }
      const bodyLen = Number(m[1]);
      if (!Number.isSafeInteger(bodyLen) || bodyLen < 0 || bodyLen > MAX_BUFFER_BYTES) {
        rawBuffer = Buffer.alloc(0);
        sendResponse({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Frame exceeds 4MB limit' } });
        return;
      }
      const frameEnd = term.idx + term.len + bodyLen;
      if (rawBuffer.length < frameEnd) return;

      const bodyText = rawBuffer.subarray(term.idx + term.len, frameEnd).toString('utf8');
      rawBuffer = rawBuffer.subarray(frameEnd);
      enqueueRawJson(bodyText);
      continue;
    }

    const nlIdx = rawBuffer.indexOf('\n');
    if (nlIdx >= 0) {
      const line = rawBuffer.subarray(0, nlIdx).toString('utf8');
      rawBuffer = rawBuffer.subarray(nlIdx + 1);
      enqueueRawJson(line);
      continue;
    }

    if (flushRemainder) {
      const rem = rawBuffer.toString('utf8');
      rawBuffer = Buffer.alloc(0);
      enqueueRawJson(rem);
    }
    return;
  }
}

process.stdin.on('data', (chunk) => {
  const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
  if (rawBuffer.length + buf.length > MAX_BUFFER_BYTES) {
    rawBuffer = Buffer.alloc(0);
    sendResponse({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Input buffer exceeded 4MB limit' } });
    return;
  }
  rawBuffer = Buffer.concat([rawBuffer, buf]);
  drainBuffer(false);
});

process.stdin.on('end', () => {
  drainBuffer(true);
});
