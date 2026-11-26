# Requirements Document — `mcp-control-plane` (Dual-Transport MCP & Hook Gate)

## Introduction
`mcp-control-plane` exposes SpecForge's compiler, shrinking fuzzer, side-by-side drift race, hook guard, and `Ed25519` receipt verifier over the **Model Context Protocol (MCP)** across both `stdio` (`.kiro/settings/mcp.json`) and Streamable HTTP (`POST /mcp`).

## Requirements

### Requirement 1: JSON-RPC 2.0 Protocol Compliance (`REQ-MCP-01`)
- **User Story**: As a Kiro IDE or Claude Code user, I want SpecForge's MCP server to complete `initialize`, `tools/list`, `tools/call`, and `resources/list` cleanly over both `stdio` and HTTP `/mcp`.
- **Acceptance Criteria**:
  1. `REQ-MCP-01`: WHEN an MCP client sends JSON-RPC 2.0 `initialize`, `tools/list`, `resources/list`, or `prompts/list` requests over `stdio` or `POST /mcp`, THE SYSTEM SHALL return spec-compliant MCP responses with structured schemas.

### Requirement 2: Executable Verification & Shrinking Tools (`REQ-MCP-02`)
- **User Story**: As an autonomous coding agent, I want to call `compile_kiro_specs`, `verify_app_invariants`, `run_drift_race`, `shrink_counterexample`, and `verify_ed25519_receipt` directly as MCP tools.
- **Acceptance Criteria**:
  1. `REQ-MCP-02`: WHEN an MCP client invokes `tools/call` for any registered SpecForge tool, THE SYSTEM SHALL execute the real underlying compiler, fuzzer, or `Ed25519` verifier and return deterministic JSON telemetry.

### Requirement 3: Pre-Tool Hook Guard (`REQ-MCP-03`)
- **User Story**: As a Kiro operator using `.kiro/hooks/pre-tool-canary-shield.json`, I want destructive shell commands and secret-exfiltration payloads blocked before execution.
- **Acceptance Criteria**:
  1. `REQ-MCP-03`: IF a `PreToolUse` hook payload contains destructive filesystem wipe commands or canary credential tokens, THEN THE SYSTEM SHALL exit non-zero and return a structured `HOOK_BLOCKED` verdict.
