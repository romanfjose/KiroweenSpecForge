# Design Document — `specforge-core`

## Overview
`packages/specforge-core/` provides seven pure ESM modules (`ears-ast-engine.mjs`, `ears-compiler.mjs`, `pbt-fuzzer.mjs`, `sandbox-worker.mjs`, `sandbox-race.mjs`, `attestation.mjs`, and `workflow-runner.mjs`) using only Node.js standard built-ins (`node:fs`, `node:path`, `node:crypto`, `node:child_process`, plus DNS/stream/socket sinkholes). Zero application-specific logic lives inside `specforge-core`; target applications register an `AppAdapter` manifest declaring their `.kiro/specs/<id>` folder, input generator, shrinker candidates, and `guarded` vs. `mutant` handlers.

## Architecture
```mermaid
flowchart LR
    MD[".kiro/specs/*/requirements.md + design.md"] --> COMP["ears-compiler.mjs + ears-ast-engine.mjs (Safe AST + Spec-IR + SHA-256)"]
    COMP --> PBT["pbt-fuzzer.mjs (Mulberry32 PRNG + Crash-Safe Deterministic Shrinker)"]
    PBT --> WORKER["sandbox-worker.mjs (Node --permission + Rolling Canary + DNS/Socket Sinkhole)"]
    WORKER --> RACE["sandbox-race.mjs (Scoped FS Allowlist + Spec-Binding + Drift Race)"]
    RACE --> ATT["attestation.mjs (Pinned RFC 8032 Ed25519 + SHA-256)"]
    WF[".kiro/workflows/*.yaml"] --> CREW["workflow-runner.mjs (Topological Parallel Kiro Crew DAG)"]
```

## Correctness Properties
- **P1 (`Deterministic Spec-IR & Safe AST Compilation` — covers `REQ-CORE-01`, `REQ-CORE-02`)**: Compiling the same `.kiro/specs/` directory twice produces byte-identical canonical JSON and identical `specSha256` digests, lowering formal EARS clauses into prototype-safe, ReDoS-safe AST predicates while failing closed (`UNBOUND_PROSE`) on ungrounded ad-hoc prose.
- **P2 (`Seeded PRNG & Crash-Safe Monotonic Shrinking` — covers `REQ-CORE-03`)**: Given identical `seed` and `runs`, `runPropertyFuzzer()` and `fuzzInlineEarsClauses()` explore deterministic input sequences, safely catch synchronous exceptions, and shrink every counterexample monotonically (`shrunkBytes <= initialBytes`).
- **P3 (`Scoped Permission Isolation & Rolling Canary Tripwire` — covers `REQ-CORE-04`)**: Subprocess workers restrict `--allow-fs-read` strictly to `packages/specforge-core` and the target `adapterDir` (blocking repo-root `.env` reads), scrub host env vars, and trip `canary.breached: true` on any decoy token (`AKIA_CANARY_KIRO_9921`, `sk_live_canary_kiroween_8842`, `ghp_canary_specforge_7731`) or sinkholed network/DNS call.
- **P4 (`Ed25519 Cryptographic Non-Malleability` — covers `REQ-CORE-05`)**: Every receipt signed by `signAttestationReceipt()` requires a 64-hex `payloadSha256`, verifies `true` under `verifyAttestationReceipt()` against the pinned authority key, and flips to `false` under any 1-byte payload mutation, untrusted keypair, or unlocked verdict when `requireSpecLock: true`.
