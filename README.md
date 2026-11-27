# 🎃 SpecForge — Executable `.kiro/specs` AST Compiler, Shrinking Fuzzer & Anti-Drift Skeleton

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Live_Cloud_Run-specforgeapp--uicbvhql2a--uc.a.run.app-0ea5e9)](https://specforgeapp-uicbvhql2a-uc.a.run.app/)
[![Built with Kiro](https://img.shields.io/badge/Kiro_Native-.kiro%2Fspecs_%2B_hooks_%2B_steering_%2B_agents_%2B_MCP_%2B_Crew-f59e0b)](.kiro/)
[![Kiroween 2026](https://img.shields.io/badge/Kiroween_2026-Skeleton_Crew_%2B_Frankenstein_Chimera-8b5cf6)](https://kiroween.devpost.com/)

> **🌐 Live Cloud Run Surfaces (Zero Install Needed):**
> - **[`https://specforgeapp-uicbvhql2a-uc.a.run.app/`](https://specforgeapp-uicbvhql2a-uc.a.run.app/)** — **SpecForge Master Cockpit** (Side-by-Side Drift Race, Live EARS-to-AST Fuzzer, Ed25519 Tamper Verifier, MCP & Crew)
> - **[`https://specforgeapp-uicbvhql2a-uc.a.run.app/apps/iam-necromancer`](https://specforgeapp-uicbvhql2a-uc.a.run.app/apps/iam-necromancer)** — **Standalone App #1:** AWS IAM Least-Privilege & Tenant Boundary Studio
> - **[`https://specforgeapp-uicbvhql2a-uc.a.run.app/apps/webhook-ossuary`](https://specforgeapp-uicbvhql2a-uc.a.run.app/apps/webhook-ossuary)** — **Standalone App #2:** Idempotent `BigInt` FinTech Webhook & Double-Entry Ledger Terminal
> - **[`https://specforgeapp-uicbvhql2a-uc.a.run.app/mcp`](https://specforgeapp-uicbvhql2a-uc.a.run.app/mcp)** — **Live Streamable HTTP JSON-RPC 2.0 MCP Endpoint**
>
> **⚡ 60-Second Local Judge Quickstart (Zero Dependencies — Stock Node.js 20+ Only):**
> ```bash
> npm test                  # Runs 15 contract, scoped Node --permission sandbox, EARS-to-AST, standalone app, MCP & Ed25519 suites
> npm run verify            # Compiles 5 .kiro/specs (0 unbound gaps) & runs 1,000+ property fuzz checks across both apps
> npm run crew              # Executes Kiro Crew parallel --strict DAG (.kiro/workflows/autonomous-spec-audit.yaml)
> npm start                 # Launches 3 Live 100vh Surfaces + HTTP MCP Server on http://127.0.0.1:4590
> ```

![SpecForge Dual-Theme Cockpit — Warm Sandstone](./cover.png)

![SpecForge Empirical Verification Scorecard](./docs/assets/benchmark-scorecard.svg)

---

## 🧟 The Everyday Villain: "Zombie Spec Drift"

Kiro's superpower is **Spec-Driven Development (SDD)**: you define crisp **EARS** requirements (`WHEN ... THE SYSTEM SHALL ...`) in `.kiro/specs/<feature>/requirements.md` and `Correctness Properties` in `design.md`.

**Why specs rot on Day 2:** Markdown specs do not compile. At 4:55 PM on Friday, an engineer or an autonomous coding agent fixes an `AccessDenied` bug or speeds up a payment webhook by editing `apps/**` directly—injecting `"Action": "*"` into AWS IAM, dropping webhook `eventId` deduplication, or dumping `AWS_SECRET_ACCESS_KEY` into debug logs—while `.kiro/specs/` still claims every invariant holds.

**SpecForge makes `.kiro/specs/` executable.** Its zero-dependency core (`packages/specforge-core/`) stitches five paradigms together:
1. **Zero-`eval` Recursive-Descent EARS-to-AST Compiler** ([`ears-ast-engine.mjs`](packages/specforge-core/src/ears-ast-engine.mjs) + [`ears-compiler.mjs`](packages/specforge-core/src/ears-compiler.mjs)) — Compiles `.kiro/specs/*/requirements.md` (`==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `not in`, `contains`, `matches`, `+`, `-`, `AND/OR/NOT`) and `design.md` Correctness Properties into prototype-safe, ReDoS-safe Spec-IR ASTs with fail-closed `UNBOUND_PROSE` detection.
2. **Seeded Shrinking Property-Based Fuzzer & SAT-Biased AST Fuzzer** ([`pbt-fuzzer.mjs`](packages/specforge-core/src/pbt-fuzzer.mjs)) — Runs `250+` seeded adversarial inputs per property (`mulberry32` PRNG), synthesizes counterexamples for unseen judge-authored EARS rules in `<25ms`, and deterministically shrinks failing traces by **`76%–85%`**.
3. **Scoped (`node --permission`) Canary Honeypot Sandbox** ([`sandbox-race.mjs`](packages/specforge-core/src/sandbox-race.mjs) + [`sandbox-worker.mjs`](packages/specforge-core/src/sandbox-worker.mjs)) — Confines `--allow-fs-read` strictly to `specforge-core` and the target app (blocking repo-root `.env` reads, `child_process`, `worker_threads`, and `dns/promises`) while scanning rolling `stdout`/`stderr` and network sinkholes for decoy secrets (`AKIA_CANARY_KIRO_9921`, `sk_live_canary_kiroween_8842`, `ghp_canary_specforge_7731`).
4. **Dual-Transport MCP Server (`stdio` Multi-Header LSP + JSONL & HTTP `/mcp`)** ([`mcp-dispatcher.mjs`](mcp-server/mcp-dispatcher.mjs)) — Exposes 7 live verification, custom AST fuzzing, hook inspection, and Kiro Crew tools natively to Kiro IDE/CLI and HTTP MCP clients.
5. **RFC 8032 `Ed25519` + `SHA-256` Spec-Lock Receipts** ([`attestation.mjs`](packages/specforge-core/src/attestation.mjs)) — Signs canonical `(specSha256, codeSha256, seed, totalPbtRuns, verdict)` tuples under a pinned authority keypair with live 1-byte tamper rejection.

---

## 🦴 Skeleton Crew Architecture: One Lean Skeleton, Two Standalone Live Web Applications

`packages/specforge-core/` is 100% domain-agnostic (`0` imports from `apps/*`, verified on every test run) and powers **two completely distinct standalone applications**:

| Component | Live Route & Folder | Domain & State Model | Drift Caught & Shrunk Counterexample |
| :--- | :--- | :--- | :--- |
| **Skeleton Core** | [`packages/specforge-core/`](packages/specforge-core/) | 7-module zero-dep EARS-to-AST compiler, shrinking fuzzer, scoped `node --permission` Canary sandbox, Kiro Crew DAG & `Ed25519` signer | Enforces `0` app coupling via `tests/contracts.test.mjs` |
| **Standalone App #1: IAM Necromancer** | `/apps/iam-necromancer` · [`apps/iam-necromancer/`](apps/iam-necromancer/) + [`public/apps/iam-necromancer/`](public/apps/iam-necromancer/) | **Cloud Security Studio (Stateless Policy AST):** Interactive AWS IAM `"Statement"`, `NotAction`, `Condition`, Explicit Deny & `aws:PrincipalOrgID` evaluator | Catches `0/4` mutant failures: wildcard `Action: "*"` escalation + `AKIA_CANARY_KIRO_9921` leak; shrinks 6-statement policy by **`-81.9%`** |
| **Standalone App #2: Webhook Ossuary** | `/apps/webhook-ossuary` · [`apps/webhook-ossuary/`](apps/webhook-ossuary/) + [`public/apps/webhook-ossuary/`](public/apps/webhook-ossuary/) | **FinTech Ledger Terminal (`BigInt` Stateful Stream):** Interactive Stripe/gateway retry dedup, out-of-order `$100M` refunds, `payout.settled` & T-account reconciler | Catches `0/4` mutant failures: duplicate retry inflation + IEEE-754 float bleed + `sk_live_canary_kiroween_8842` leak; shrinks 9-event storm by **`-78.6%`** |

![SpecForge Dual-Theme Cockpit — Obsidian Spectral Dark](./cover_dark.png)

### Add Application #3 on the Skeleton in `<25` Lines
Any new service plugs into `packages/specforge-core` with zero changes to the AST compiler, fuzzer, Canary sandbox, or `Ed25519` signer:

```js
// apps/your-service/service-adapter.mjs
export function createAppAdapter() {
  return {
    appId: 'your-service',
    runGuarded: evaluateGuarded,
    runMutant: evaluateDriftedCandidate,
    generateInput: (rng) => ({ rateLimitRps: rng.int(1, 500), burst: rng.int(1, 2000) }),
    shrinkInput: (x) => (x.burst > 10 ? [{ ...x, burst: Math.floor(x.burst / 2) }] : []),
    properties: [
      {
        id: 'P1',
        title: 'Burst Ceiling Enforced',
        coveredRequirements: ['REQ-SVC-01'],
        check: (inp, out) => ({ pass: inp.burst <= inp.rateLimitRps || out.throttled === true, violatedReq: 'REQ-SVC-01' })
      }
    ]
  };
}
```

---

## ⚙️ Deep Kiro Integration (`.kiro/` at Repository Root)

SpecForge is both **built with Kiro** and **compiles/executes its own `.kiro/` directory at runtime**:

```text
.kiro/
├── specs/                        # 5 Complete EARS + Correctness-Property Specs (19 EARS, 18 Properties, 0 Unbound)
│   ├── specforge-core/           # Recursive-descent EARS-to-AST compiler, shrinking fuzzer, Canary sandbox & Ed25519
│   ├── iam-necromancer/          # Standalone App #1: Cloud IAM least-privilege studio & tenant org boundary
│   ├── webhook-ossuary/          # Standalone App #2: Idempotent payment webhooks & BigInt T-account ledger
│   ├── mcp-control-plane/        # Multi-header LSP stdio + JSONL + Streamable HTTP (/mcp) JSON-RPC 2.0
│   └── executive-cockpit/        # Dual-theme 100vh 3-surface workbench & tamper verifier
├── steering/                     # 4 Context-Aware Steering Rules (always + fileMatch + manual)
│   ├── product.md                # inclusion: always — Zombie Spec Drift mission & 2-app architecture
│   ├── architecture.md           # inclusion: always — Pure skeleton seam, <600L modularity, honest telemetry
│   ├── spec-first-guard.md       # inclusion: fileMatch (["apps/**/*.mjs", "public/apps/**/*.js"])
│   └── autopsy-heal.md           # inclusion: manual (/autopsy-heal) — Shrunk counterexample repair loop
├── hooks/                        # 4 Executable v1 Event Hooks
│   ├── post-save-spec-compile.json   # PostFileSave on .kiro/specs/**/*.md -> node cli.mjs compile --strict
│   ├── post-save-drift-gate.json     # PostFileSave on (packages|apps|public/apps)/** -> node cli.mjs verify --strict
│   ├── pre-tool-canary-shield.json   # PreToolUse (shell/bash/execute*) -> node cli.mjs hook-guard pre-tool (exits 2)
│   └── session-stop-attest.json      # Stop -> node cli.mjs attest (signs Ed25519 receipt)
├── agents/                       # Native Kiro CLI V3 Custom Agent JSON Manifests + Prompts
│   ├── spec-compiler-agent.json      # Read-only Spec-IR & EARS AST validator (@specforge MCP)
│   ├── drift-breaker-agent.json      # Parallel Canary fuzzer & counterexample shrinker
│   ├── patch-surgeon-agent.json      # Scoped apps/** drift healer (denies .kiro/specs/** edits)
│   └── prompts/*.md                  # Role system prompts referenced via file://./prompts/...
├── settings/
│   └── mcp.json                  # Registers local stdio MCP server (mcp-server/index.mjs)
└── workflows/
    └── autonomous-spec-audit.yaml # Executable Kiro Crew parallel --strict DAG (npm run crew)
```

---

## 📊 Documentation & Engineering Logs
- [**`docs/BUILD_LOG.md`**](docs/BUILD_LOG.md) — Measured cold-boot timings, EARS-to-AST parser security guards, scoped `node --permission` isolation, and shrinking PRNG benchmarks.
- [**`docs/REVIEW.md`**](docs/REVIEW.md) — Multi-round adversarial Clean-Room review findings and verified fixes across compiler, security, domain logic, and UX.

## 📄 License
Released under the [MIT License](LICENSE) — Copyright (c) 2026 ZeroBleed Systems (Cuyo Labs).
