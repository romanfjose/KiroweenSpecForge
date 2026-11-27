# SpecForge Engineering Build Log (`docs/BUILD_LOG.md`)

## 1. Architectural Choices & Measured Timings

| Subsystem | Design Choice | Measured Performance (Node v22, Windows 11) | Trade-off & Rationale |
| :--- | :--- | :--- | :--- |
| **EARS-to-AST Compiler** (`ears-ast-engine.mjs` + `ears-compiler.mjs`) | Zero-dependency recursive-descent predicate parser (`==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `not in`, `contains`, `matches`, `+`, `-`, `AND/OR/NOT`) + quote-masked EARS splitter + ReDoS & prototype-pollution guards | **`2.8 ms`** across all 5 Kiro specs (`19` EARS clauses, `18` Correctness Properties, `0` unbound gaps) | Eliminates `eval()` / `new Function()` completely while compiling unseen judge-authored EARS predicates and failing closed (`UNBOUND_PROSE`) on ungrounded ad-hoc prose. |
| **Seeded Shrinking PBT & Boundary AST Fuzzer** (`pbt-fuzzer.mjs` + `ears-ast-engine.mjs`) | Deterministic `mulberry32` PRNG + crash-safe greedy byte-complexity reducer + SAT-biased domain hint extraction (`Path == Path`, regex sample synthesis, multi-`contains`, float intervals) | **`19–36 ms`** for `1,000` property runs; **`< 15 ms`** to synthesize & shrink custom inline EARS counterexamples | Pure deterministic seeds (`20261201..20261204`) guarantee identical shrunk counterexamples (`-78.6%` to `-81.9%`) on every OS without LLM latency. |
| **Scoped Canary Sandbox** (`sandbox-race.mjs` + `sandbox-worker.mjs`) | C++ `node --permission` scoped strictly to `packages/specforge-core` + `adapterDir` (blocking repo-root `.env` reads) + rolling 128-byte stream scanner + `dns/promises` & socket sinkhole | **`~82 ms`** per isolated subprocess worker (`0.00%` host env exposure) | Prevents untrusted mutant code from reading workspace `.env` secrets, spawning child processes, or splitting Canary tokens across `stdout` chunk boundaries. |
| **Cryptographic Attestation** (`attestation.mjs`) | Recursive key-sorted canonical JSON + mandatory 64-hex `SHA-256` + `node:crypto` RFC 8032 `Ed25519` (`ephemeral` keypair in production containers when unseeded) | **`0.4 ms`** per sign + verify cycle | Enforces both signature authenticity and `SPEC_LOCK_VERIFIED` verdict locking (`requireSpecLock: true`) so `SPEC_DRIFT_BLOCKED` receipts never pass CI gates. |
| **Three `100vh` Dual-Theme Surfaces** (`public/*`, `public/apps/*`) | Master Cockpit (`/`) + Standalone App #1 (`/apps/iam-necromancer`) + Standalone App #2 (`/apps/webhook-ossuary`) sharing CSS variables & `localStorage` theme sync | **`< 35 ms`** `/api/bootstrap`; `scrollHeight <= innerHeight` across all 3 surfaces at `1440x900` & `1280x720` | Gives Skeleton Crew judges two genuinely distinct, standalone end-user tools plus the overarching SpecForge compiler/fuzzer cockpit with zero page scroll. |

## 2. Real Issues Encountered & Fixed During Development
1. **Quote-Blind EARS Splitting & Prototype Pollution on Dynamic Paths**:
   - *Symptom:* Quoted uppercase strings (`WHEN banner == "THE USER SHALL PASS"`) split EARS clauses prematurely, and dynamic AST fuzzing on `__proto__.polluted` risked mutating `Object.prototype` in-process.
   - *Fix:* Masked string literals prior to anchored EARS regex splitting and blocked `__proto__`, `constructor`, and `prototype` at AST parse, `Object.hasOwn` lookup, and nested assignment time.
2. **AWS IAM `Deny` `NotAction` & Conditional `StringNotEquals` Edge Cases**:
   - *Symptom:* Service Control Policies using `Effect: "Deny"` with `NotAction` or `Condition.StringNotEquals["aws:PrincipalOrgID"]` require evaluating exclusions and org conditions on `Deny` rules as well as `Allow` rules.
   - *Fix:* Unified `statementMatchesActionAndResource()` and case-insensitive `evaluateStatementConditions()` across `iam-evaluator.mjs` and `iam-adapter.mjs`.
3. **Non-Root Docker Container `/app/state` Write Permission**:
   - *Symptom:* Running `POST /api/workflow` (`node cli.mjs attest`) inside Alpine `USER specforge` failed with `EACCES` when creating `/app/state`.
   - *Fix:* Pre-created and chowned `/app/state` in `Dockerfile` and added single-flight workflow coalescing in `server.mjs`.
