---
inclusion: manual
---

# `/autopsy-heal` — Counterexample Shrinking & Spec-Safe Repair Workflow

When invoked manually via `/autopsy-heal` after a Kiro hook or CI gate reports **ZOMBIE SPEC DRIFT**:

1. **Inspect Minimal Shrunk Counterexample**:
   - Run `node cli.mjs race --json` or invoke MCP tool `shrink_counterexample` to retrieve the exact shrunk input payload, violated `REQ-*` EARS clause, and violated `P*` Correctness Property.
2. **Check Canary Sinkhole**:
   - Verify `canary.breached === false`. If `AKIA_CANARY_KIRO_9921` or `sk_live_canary_kiroween_8842` appeared in stdout, stderr, or outbound HTTP sinkhole telemetry, strip all environment/secret serialization immediately.
3. **Repair Code, Never Dilute Spec**:
   - Unless the human explicitly requested a requirement change in `.kiro/specs/*/requirements.md`, repair the application implementation to satisfy the existing EARS clause.
4. **Re-Verify & Sign Receipt**:
   - Run `node cli.mjs verify --strict` and `npm test`, then confirm the `Ed25519` attestation signature verifies cleanly.
