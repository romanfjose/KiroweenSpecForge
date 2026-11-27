# Implementation Plan — `iam-necromancer`

- [x] 2.1 Implement strict least-privilege AWS IAM evaluator (`NotAction`, `Condition`, case-insensitive `aws:PrincipalOrgID`) in `apps/iam-necromancer/iam-evaluator.mjs`.
- [x] 2.2 Implement drifted Friday hotfix mutant (`evaluateIamRequestVibeMutant`) in `apps/iam-necromancer/iam-mutants.mjs` and `P1..P4` shrinker adapter in `apps/iam-necromancer/iam-adapter.mjs`.
- [x] 2.3 Build standalone `100vh` Cloud Policy Studio (`public/apps/iam-necromancer/index.html`, `iam-studio.js`) wired to `POST /api/apps/iam-necromancer/evaluate` with live `Ed25519` receipts.
