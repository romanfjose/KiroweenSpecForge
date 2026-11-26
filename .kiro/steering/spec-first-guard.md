---
inclusion: fileMatch
fileMatchPattern: "apps/**/*.mjs"
---

# Domain App Modification Guard (`apps/**`)

You are reading or editing one of the Skeleton Crew target applications (`apps/iam-necromancer/**` or `apps/webhook-ossuary/**`).

Before saving changes to any `apps/**/*.mjs` module:
1. Read the corresponding spec folder in `.kiro/specs/iam-necromancer/` or `.kiro/specs/webhook-ossuary/`.
2. Confirm every EARS requirement (`REQ-*`) in `requirements.md` and every Correctness Property (`P1..P4`) in `design.md` remains satisfied by the `"guarded"` variant.
3. Keep intentional drift mutants isolated inside `iam-mutants.mjs` and `ledger-mutants.mjs` so `/race` and property-shrinking benchmarks can deterministically compare the **Unprotected Vibe-Patched Mutant** against the **SpecForge-Guarded Build**.
4. Never weaken a property predicate or test assertion to make a broken handler pass; run `node cli.mjs verify --strict` to confirm `Ed25519` attestation validity.
