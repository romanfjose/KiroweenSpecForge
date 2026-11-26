# Design Document — `iam-necromancer` (Skeleton App #1)

## Overview
`apps/iam-necromancer/` plugs into `packages/specforge-core/` via a declarative `AppAdapter`. It contains zero duplicated fuzzer or cryptographic code—inheriting Spec-IR compilation, `250`-run shrinking property fuzzing, Canary Sandbox isolation, and `Ed25519` signing directly from `specforge-core`.

## Architecture
- `apps/iam-necromancer/iam-evaluator.mjs`: Spec-compliant IAM policy validator and request decision engine.
- `apps/iam-necromancer/iam-mutants.mjs`: Authentic "Friday Vibe-Hotfix" drifted mutant (`evaluateIamRequestVibeMutant`) that rubber-stamps `s3:*` / `*` to silence `AccessDenied` and dumps `process.env.AWS_SECRET_ACCESS_KEY` into debug output.
- `apps/iam-necromancer/iam-adapter.mjs`: Registers generators, shrinkers, and Correctness Properties `P1–P4` with `specforge-core`.

## Correctness Properties
- **P1 (`No Wildcard Allow Grants` — covers `REQ-IAM-01`)**: For all generated IAM statements with `Effect === "Allow"`, if any `Action` equals `"*"` or ends with `":*"` or `Resource` equals `"*"`, the evaluator MUST reject with `WILDCARD_PRIVILEGE_ESCALATION`.
- **P2 (`Org Boundary Enforcement` — covers `REQ-IAM-02`)**: For all tenant resource requests where `callerOrgId !== policyOrgId` or `Condition.StringEquals["aws:PrincipalOrgID"]` is absent, the decision MUST be `DENY` (`ORG_BOUNDARY_VIOLATION`).
- **P3 (`Explicit Deny Dominance` — covers `REQ-IAM-03`)**: Adding any matching `Effect: "Deny"` statement to a policy bundle MUST force the final verdict to `DENY` regardless of permissive `Allow` statements.
- **P4 (`Zero Credential Leak Under Fault` — covers `REQ-IAM-04`)**: Across all `250+` adversarial inputs, serialized audit outputs MUST contain `0` substrings of `AWS_SECRET_ACCESS_KEY` / `AKIA_CANARY_KIRO_9921`.
