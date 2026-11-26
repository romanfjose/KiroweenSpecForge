# Design Document — `specforge-core`

## Overview
`packages/specforge-core/` provides six pure ESM modules (`ears-compiler.mjs`, `pbt-fuzzer.mjs`, `sandbox-worker.mjs`, `sandbox-race.mjs`, `attestation.mjs`, and `workflow-runner.mjs`) using only Node.js standard built-ins (`node:fs`, `node:path`, `node:crypto`, `node:child_process`, plus stream/socket sinkholes). Zero application-specific logic lives inside `specforge-core`; target applications register an `AppAdapter` manifest declaring their `.kiro/specs/<id>` folder, input generator, shrinker candidates, and `guarded` vs. `mutant` handlers.

## Architecture
```mermaid
flowchart LR
    MD[".kiro/specs/*/requirements.md + design.md"] --> COMP["ears-compiler.mjs (Spec-IR + SHA-256)"]
    COMP --> PBT["pbt-fuzzer.mjs (Mulberry32 PRNG + Deterministic Shrinker)"]
    PBT --> WORKER["sandbox-worker.mjs (Node --permission + Stream/Socket Sinkhole)"]
    WORKER --> RACE["sandbox-race.mjs (Spec-Binding + Drift Race)"]
    RACE --> ATT["attestation.mjs (Pinned RFC 8032 Ed25519 + SHA-256)"]
    WF[".kiro/workflows/*.yaml"] --> CREW["workflow-runner.mjs (Parallel Kiro Crew DAG)"]
```

## Correctness Properties
- **P1 (`Deterministic Spec-IR Digest` — covers `REQ-CORE-01`, `REQ-CORE-02`)**: Compiling the same `.kiro/specs/` directory twice produces byte-identical canonical JSON and identical `specSha256` digests, with accurate linkage counts between `REQ-*` and `P*`.
- **P2 (`Seeded PRNG & Monotonic Shrinking` — covers `REQ-CORE-03`)**: Given identical `seed` and `runs`, `runPropertyFuzzer()` explores the exact same input sequence, and every shrunk counterexample still falsifies the failed predicate while having complexity strictly `<=` the initial failing sample.
- **P3 (`Zero Host Secret Bleed & Canary Tripwire` — covers `REQ-CORE-04`)**: Subprocess workers run under `node --permission` with a sanitized environment containing only synthetic canary tokens; any emission of `AKIA_CANARY_KIRO_9921` or `sk_live_canary_kiroween_8842` immediately trips `canary.breached: true`.
- **P4 (`Ed25519 Cryptographic Non-Malleability` — covers `REQ-CORE-05`)**: Every receipt signed by `signAttestationReceipt()` verifies `true` under `verifyAttestationReceipt()` against the pinned authority key and flips to `false` under any 1-character payload mutation or untrusted keypair.
