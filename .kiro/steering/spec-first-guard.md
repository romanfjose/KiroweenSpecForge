---
inclusion: fileMatch
fileMatchPattern: ["apps/**/*.mjs", "public/apps/**/*.js"]
---

# Domain App Modification Guard (`apps/**` & `public/apps/**`)

You are reading or editing one of the Skeleton Crew target applications (`apps/iam-necromancer/**`, `apps/webhook-ossuary/**`, or their standalone web studios under `public/apps/**`).

Before saving changes:
1. Read the corresponding spec folder in `.kiro/specs/iam-necromancer/` or `.kiro/specs/webhook-ossuary/`.
2. Confirm every EARS requirement (`REQ-*`) in `requirements.md` and every Correctness Property (`P1..P4`) in `design.md` remains satisfied by the `"guarded"` variant.
3. Keep intentional drift mutants isolated inside `iam-mutants.mjs` and `ledger-mutants.mjs` so `/api/race` and standalone comparisons deterministically contrast the **Unprotected Vibe-Patched Mutant** against the **SpecForge-Guarded Build**.
4. Never weaken a property predicate or test assertion to make a broken handler pass; run `node cli.mjs verify --strict` to confirm `Ed25519` attestation validity.
