# Requirements Document — `specforge-core` (The Executable Spec Skeleton)

## Introduction
`specforge-core` is the zero-dependency, domain-agnostic skeleton foundation of **SpecForge**. It compiles human-readable `.kiro/specs/<feature>/requirements.md` (EARS notation) and `design.md` (`Correctness Properties`) into a deterministic **Spec Intermediate Representation (Spec-IR)**, executes seeded shrinking property-based fuzzing, runs side-by-side canary-isolated drift races, and signs RFC 8032 `Ed25519` attestation receipts.

## Glossary
- **EARS Clause**: Easy Approach to Requirements Syntax statement (`WHEN`, `WHILE`, `IF ... THEN THE SYSTEM SHALL [NOT] ...`).
- **Spec-IR**: Canonical JSON graph linking `REQ-*` clauses to `P*` Correctness Properties and `SHA-256` content digests.
- **Shrinking Fuzzer**: Deterministic PRNG property runner that reduces a failing input sequence to a minimal counterexample.
- **Canary Sandbox**: Isolated child-process execution harness seeded with decoy credentials (`AKIA_CANARY_KIRO_9921`, `sk_live_canary_kiroween_8842`).

## Requirements

### Requirement 1: Deterministic EARS & Property Compilation (`REQ-CORE-01`)
- **User Story**: As a Kiro developer, I want `.kiro/specs/` Markdown files compiled into a canonical Spec-IR with cryptographic digests so any spec change or unlinked requirement is detected immediately.
- **Acceptance Criteria**:
  1. `REQ-CORE-01`: WHEN a `.kiro/specs/<feature>` directory is compiled, THE SYSTEM SHALL parse every EARS clause (`WHEN`, `WHILE`, `IF`) and every `P*` Correctness Property into a deterministic Spec-IR JSON graph with an exact `SHA-256` digest.
  2. `REQ-CORE-02`: IF any `REQ-*` EARS clause is not referenced by at least one `P*` Correctness Property in `design.md`, THEN THE SYSTEM SHALL flag an unlinked coverage gap in the compiled Spec-IR report.

### Requirement 2: Seeded Shrinking Property-Based Fuzzing (`REQ-CORE-03`)
- **User Story**: As an on-call engineer, I want failing property inputs shrunk automatically to the smallest counterexample so I can fix Spec Drift in seconds rather than debugging a 50-event trace.
- **Acceptance Criteria**:
  1. `REQ-CORE-03`: WHEN a Correctness Property fails under seeded fuzzing, THE SYSTEM SHALL deterministically shrink the failing input candidate to a minimal reproducible counterexample while preserving repeatability for identical seeds.

### Requirement 3: Canary Sandbox Isolation & Ed25519 Attestation (`REQ-CORE-04`)
- **User Story**: As a security lead, I want untrusted mutant code executed inside a canary-seeded subprocess and every clean verification signed with `Ed25519` so neither leaked secrets nor tampered receipts can slip into production.
- **Acceptance Criteria**:
  1. `REQ-CORE-04`: WHILE executing untrusted or mutant application handlers inside the sandbox, THE SYSTEM SHALL NOT expose real host credentials and SHALL flag a canary breach if decoy tokens (`AKIA_CANARY_KIRO_9921` or `sk_live_canary_kiroween_8842`) appear in stdout, stderr, or return payloads.
  2. `REQ-CORE-05`: WHEN verification completes, THE SYSTEM SHALL sign the canonical Spec-Lock payload (`specSha256`, `codeSha256`, `totalRuns`, `verdict`) using RFC 8032 `Ed25519` and reject any 1-byte payload mutation during verification.
