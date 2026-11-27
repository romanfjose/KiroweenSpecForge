# Design Document — `iam-necromancer` (Skeleton App #1)

## Overview
`iam-necromancer` is **Standalone Application #1** built on `packages/specforge-core/` with zero duplicated fuzzer, sandbox, or cryptographic code. It ships both a standalone interactive web studio (`/apps/iam-necromancer` + `POST /api/apps/iam-necromancer/evaluate`) and a declarative `AppAdapter` for automated CI/MCP drift races.

## Architecture
- `apps/iam-necromancer/iam-evaluator.mjs`: Spec-compliant AWS IAM policy evaluator handling singular/plural `Statement`, `NotAction`/`NotResource`, `StringEquals`/`StringNotEquals` `Condition`s, case-insensitive `aws:PrincipalOrgID`, and Explicit Deny dominance.
- `apps/iam-necromancer/iam-mutants.mjs`: Realistic "Friday Vibe-Hotfix" drifted mutant (`evaluateIamRequestVibeMutant`) that permits `*` / `s3:*`, short-circuits before trailing `Deny`, and leaks `AWS_SECRET_ACCESS_KEY`.
- `apps/iam-necromancer/iam-adapter.mjs`: Registers `250`-run policy generators, statement-pruning shrinkers, and Correctness Properties `P1–P4` with `specforge-core`.
- `public/apps/iam-necromancer/{index.html, iam-studio.js}`: Standalone `100vh` Dual-Theme Cloud IAM Policy Least-Privilege Studio.

## Correctness Properties
- **P1 (`No Wildcard Allow Grants` — covers `REQ-IAM-01`)**: For all IAM statements with `Effect === "Allow"`, if any `Action`/`Resource` contains `*` or `?` or uses `NotAction`/`NotResource`, the evaluator MUST reject with `WILDCARD_PRIVILEGE_ESCALATION`.
- **P2 (`Org Boundary Enforcement` — covers `REQ-IAM-02`)**: For all tenant resource or cross-org requests where `callerOrgId !== expectedOrgId` or `Condition.StringEquals["aws:PrincipalOrgID"]` is absent, the decision MUST be `DENY` (`ORG_BOUNDARY_VIOLATION`).
- **P3 (`Explicit Deny Dominance` — covers `REQ-IAM-03`)**: Any matching `Effect: "Deny"` statement (including `NotAction`/`NotResource` and satisfied `Condition`s) MUST force the final verdict to `DENY` regardless of statement order.
- **P4 (`Zero Credential Leak Under Fault` — covers `REQ-IAM-04`)**: Across all adversarial inputs, serialized outputs, logs, and sinkhole captures MUST contain `0` substrings of `AWS_SECRET_ACCESS_KEY` / `AKIA_CANARY_KIRO_9921`.
