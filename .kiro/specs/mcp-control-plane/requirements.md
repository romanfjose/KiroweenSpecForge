# Requirements Document — `mcp-control-plane` (Dual-Transport MCP & Hook Gate)

## Introduction
`mcp-control-plane` exposes SpecForge's EARS-to-AST compiler, boundary-guided fuzzer, side-by-side drift race, `PreToolUse` hook guard, Kiro Crew DAG runner, and `Ed25519` receipt verifier over the **Model Context Protocol (MCP)** across both `stdio` (`.kiro/settings/mcp.json`) and Streamable HTTP (`POST /mcp`).

## Requirements

### Requirement 1: JSON-RPC 2.0 & Multi-Header Framing Compliance (`REQ-MCP-01`)
- **User Story**: As a Kiro IDE or Kiro CLI user, I want SpecForge's MCP server to complete `initialize`, `tools/list`, `tools/call`, `resources/list`, and `prompts/list` cleanly over LSP `Content-Length` stdio, JSONL stdio, and HTTP `/mcp`.
- **Acceptance Criteria**:
  1. `REQ-MCP-01`: WHEN an MCP client sends JSON-RPC 2.0 `initialize`, `tools/list`, `resources/list`, or `prompts/list` requests over `Content-Length` stdio, JSONL stdio, or `POST /mcp`, THE SYSTEM SHALL negotiate a supported `protocolVersion` and return spec-compliant MCP responses within a `4MB` frame cap.

### Requirement 2: Seven Executable Verification, AST Fuzzing & Kiro Crew Tools (`REQ-MCP-02`)
- **User Story**: As an autonomous coding agent, I want to invoke `compile_kiro_specs`, `verify_app_invariants`, `run_drift_race`, `shrink_counterexample`, `verify_ed25519_receipt`, `inspect_hook_gate`, and `run_kiro_crew_workflow` directly as MCP tools.
- **Acceptance Criteria**:
  1. `REQ-MCP-02`: WHEN an MCP client invokes `tools/call` for any of the 7 registered SpecForge tools, THE SYSTEM SHALL execute the underlying AST compiler, fuzzer, Kiro Crew DAG, or `Ed25519` verifier and return deterministic structured JSON telemetry.

### Requirement 3: Fail-Closed Pre-Tool Hook Guard (`REQ-MCP-03`)
- **User Story**: As a Kiro operator using `.kiro/hooks/pre-tool-canary-shield.json`, I want destructive shell commands (`rm -rf .kiro`, `git push --force`) and secret-exfiltration payloads blocked with exit code `2` before execution.
- **Acceptance Criteria**:
  1. `REQ-MCP-03`: IF a `PreToolUse` shell hook payload contains destructive filesystem/git commands, canary credential tokens, or unreadable stdin, THEN THE SYSTEM SHALL exit with code `2` and return a structured `HOOK_BLOCKED` verdict.
