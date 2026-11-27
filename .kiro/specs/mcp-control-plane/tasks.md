# Implementation Plan — `mcp-control-plane`

- [x] 4.1 Implement shared 7-tool JSON-RPC 2.0 MCP dispatcher (`compile_kiro_specs` with inline AST fuzzing, `verify_app_invariants`, `run_drift_race`, `shrink_counterexample`, `verify_ed25519_receipt`, `inspect_hook_gate`, `run_kiro_crew_workflow`) in `mcp-server/mcp-dispatcher.mjs`.
- [x] 4.2 Implement multi-header LSP `Content-Length` + JSONL `stdio` transport with `4MB` frame cap in `mcp-server/index.mjs` wired to `.kiro/settings/mcp.json` and `.kiro/agents/*.json`.
- [x] 4.3 Mount `GET /mcp` and `POST /mcp` endpoints in `server.mjs` and exit-code-`2` `hook-guard` command in `cli.mjs`.
