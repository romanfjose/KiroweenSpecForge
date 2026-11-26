# Implementation Plan — `iam-necromancer`

- [x] 2.1 Implement strict least-privilege IAM policy & request evaluator in `apps/iam-necromancer/iam-evaluator.mjs`.
- [x] 2.2 Implement realistic drifted hotfix mutant (`evaluateIamRequestVibeMutant`) in `apps/iam-necromancer/iam-mutants.mjs`.
- [x] 2.3 Wire `250`-run IAM policy generator, counterexample shrinker, and properties `P1..P4` in `apps/iam-necromancer/iam-adapter.mjs`.
