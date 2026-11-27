# Implementation Plan — `specforge-core`

- [x] 1.1 Implement `packages/specforge-core/src/ears-ast-engine.mjs` for zero-`eval` recursive-descent EARS AST compilation, prototype-pollution & ReDoS guards, and SAT-biased boundary fuzzing.
- [x] 1.2 Implement `packages/specforge-core/src/ears-compiler.mjs` for quote-safe EARS splitting, `Correctness Properties` (`P1..Pn`) linkage, and `PROPERTY_CONTRACT_BOUND` Spec-IR generation.
- [x] 1.3 Implement `packages/specforge-core/src/pbt-fuzzer.mjs` with seeded `mulberry32` PRNG, cloned input isolation, crash-safe `250+` run execution, and multi-pass counterexample shrinking.
- [x] 1.4 Implement `packages/specforge-core/src/sandbox-worker.mjs` and `sandbox-race.mjs` for scoped `node --permission` subprocess isolation, rolling-window Canary stream/DNS/socket scanning, and side-by-side drift races.
- [x] 1.5 Implement `packages/specforge-core/src/attestation.mjs` and `workflow-runner.mjs` for pinned RFC 8032 `Ed25519` + `SHA-256` receipt signing and topological parallel Kiro Crew YAML DAG execution.
