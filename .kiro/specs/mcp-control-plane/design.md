# Design Document — `mcp-control-plane`

## Overview
A single shared MCP dispatcher (`mcp-server/mcp-dispatcher.mjs`) backs both `mcp-server/index.mjs` (line-delimited JSON-RPC over `stdin`/`stdout`) and `server.mjs` (`POST /mcp` + `GET /mcp` server discovery metadata), ensuring 100% parity between local Kiro IDE `stdio` sessions and remote HTTP agent harnesses.

## Correctness Properties
- **P1 (`Transport Parity` — covers `REQ-MCP-01`, `REQ-MCP-02`)**: Identical JSON-RPC `initialize`, `tools/list`, and `tools/call` payloads return structurally identical result schemas across `stdio` and `POST /mcp`.
- **P2 (`Deterministic Error Codes` — covers `REQ-MCP-01`)**: Unknown MCP methods or malformed tool arguments return standard JSON-RPC error codes (`-32601` / `-32602`) without crashing the server loop.
- **P3 (`Pre-Tool Guard Fail-Closed` — covers `REQ-MCP-03`)**: Malicious tool inputs (`rm -rf /`, `rm -rf .kiro`, `curl ... $AWS_SECRET_ACCESS_KEY`) deterministically return `blocked: true` (`allowed: false`, `verdict: "HOOK_BLOCKED"`) and non-zero exit code under `cli.mjs hook-guard pre-tool`.
