#!/usr/bin/env node
// mcp-server/index.mjs
// Native Stdio Model Context Protocol (MCP) Server supporting BOTH LSP Content-Length framing & newline-delimited JSON-RPC

import { handleMcpJsonRpc } from './mcp-dispatcher.mjs';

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

function drainBuffer(flushRemainder = false) {
  while (rawBuffer.length > 0) {
    const asciiHead = rawBuffer.subarray(0, Math.min(rawBuffer.length, 64)).toString('utf8');
    if (/^Content-Length:/i.test(asciiHead)) {
      useContentLengthFraming = true;
      const headerEnd = rawBuffer.indexOf('\r\n\r\n');
      const altHeaderEnd = headerEnd < 0 ? rawBuffer.indexOf('\n\n') : -1;
      const sepIdx = headerEnd >= 0 ? headerEnd : altHeaderEnd;
      const sepLen = headerEnd >= 0 ? 4 : 2;
      if (sepIdx < 0) return;

      const headerStr = rawBuffer.subarray(0, sepIdx).toString('utf8');
      const m = /Content-Length:\s*(\d+)/i.exec(headerStr);
      if (!m) {
        rawBuffer = rawBuffer.subarray(sepIdx + sepLen);
        continue;
      }
      const bodyLen = Number(m[1]);
      const frameEnd = sepIdx + sepLen + bodyLen;
      if (rawBuffer.length < frameEnd) return;

      const bodyText = rawBuffer.subarray(sepIdx + sepLen, frameEnd).toString('utf8');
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
  rawBuffer = Buffer.concat([rawBuffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
  drainBuffer(false);
});

process.stdin.on('end', () => {
  drainBuffer(true);
});
