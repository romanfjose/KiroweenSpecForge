# Design Document — `mcp-control-plane`

## Overview
A single shared MCP dispatcher (`mcp-server/mcp-dispatcher.mjs`) backs both `mcp-server/index.mjs` (supporting multi-header LSP `Content-Length` framing and newline-delimited JSON-RPC over `stdin`/`stdout` with a `4MB` buffer guard) and `server.mjs` (`POST /mcp` + `GET /mcp` discovery), ensuring 100% parity across Kiro IDE, `kiro-cli` custom agents (`.kiro/agents/*.json`), and HTTP MCP clients.

## Correctness Properties
- **P1 (`Dual-Framing & HTTP Transport Parity` — covers `REQ-MCP-01`, `REQ-MCP-02`)**: Identical JSON-RPC `initialize`, `tools/list` (all 7 tools), and `tools/call` payloads return structurally identical result schemas across `Content-Length` stdio, JSONL stdio, and `POST /mcp`.
- **P2 (`Protocol Version Negotiation & Error Safety` — covers `REQ-MCP-01`)**: Unsupported `protocolVersion` values negotiate cleanly to `'2024-11-05'`, `params: null` or array `arguments` never crash, and unknown methods/tools return JSON-RPC `-32601` / `-32602`.
- **P3 (`Pre-Tool Guard Exit-Code-2 Fail-Closed` — covers `REQ-MCP-03`)**: Hostile shell payloads (`rm -rf .kiro`, `rd /s /q .kiro`, `git push origin main --force`, `$AWS_SECRET_ACCESS_KEY`) deterministically return `blocked: true` (`verdict: "HOOK_BLOCKED"`) and exit code `2` under `cli.mjs hook-guard pre-tool`.
