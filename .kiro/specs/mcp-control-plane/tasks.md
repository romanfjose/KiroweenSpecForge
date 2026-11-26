# Implementation Plan — `mcp-control-plane`

- [x] 4.1 Implement shared JSON-RPC 2.0 MCP tool/resource/prompt dispatcher in `mcp-server/mcp-dispatcher.mjs`.
- [x] 4.2 Implement `stdio` transport entrypoint in `mcp-server/index.mjs` wired to `.kiro/settings/mcp.json`.
- [x] 4.3 Mount `GET /mcp` and `POST /mcp` Streamable HTTP endpoints in `server.mjs` and `hook-guard` command in `cli.mjs`.
