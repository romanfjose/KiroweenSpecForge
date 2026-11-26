# Implementation Plan — `specforge-core`

- [x] 1.1 Implement `packages/specforge-core/src/ears-compiler.mjs` to parse EARS clauses (`WHEN`/`WHILE`/`IF`), `Correctness Properties` (`P1..Pn`), and validate adapter-to-spec parity.
- [x] 1.2 Implement `packages/specforge-core/src/pbt-fuzzer.mjs` with seeded `mulberry32` PRNG, `250+` run property execution, and multi-pass counterexample shrinking.
- [x] 1.3 Implement `packages/specforge-core/src/sandbox-worker.mjs` and `sandbox-race.mjs` for `node --permission` subprocess isolation, real-time Canary stream scanning, and side-by-side drift races.
- [x] 1.4 Implement `packages/specforge-core/src/attestation.mjs` for canonical JSON serialization and pinned RFC 8032 `Ed25519` + `SHA-256` receipt signing and tamper detection.
- [x] 1.5 Implement `packages/specforge-core/src/workflow-runner.mjs` for parallel Kiro Crew YAML DAG execution and export unified Skeleton API in `packages/specforge-core/index.mjs`.
