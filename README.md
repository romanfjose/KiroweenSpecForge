# 🎃 SpecForge — Executable `.kiro/specs` Compiler, Shrinking Fuzzer & Anti-Drift Skeleton

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Built with Kiro](https://img.shields.io/badge/Kiro_Native-.kiro%2Fspecs_%2B_hooks_%2B_steering_%2B_MCP_%2B_Crew-f59e0b)](.kiro/)
[![Kiroween 2026](https://img.shields.io/badge/Kiroween_2026-Skeleton_Crew_%2B_Frankenstein_Chimera-8b5cf6)](https://kiroween.devpost.com/)

> **60-Second Judge Quickstart (Zero Dependencies — Node.js 20+ Only):**
> ```bash
> npm test                  # Runs 13 contract, Node --permission sandbox, shrinking PBT, MCP & Ed25519 suites
> npm run verify            # Compiles 5 .kiro/specs & runs 1,000+ property fuzz checks across both apps
> npm run crew              # Executes Kiro Crew parallel DAG (.kiro/workflows/autonomous-spec-audit.yaml)
> npm start                 # Launches Dual-Theme 100vh Cockpit + HTTP MCP Server on http://127.0.0.1:4590
> ```

![SpecForge Dual-Theme Cockpit — Warm Sandstone](./cover.png)

![SpecForge Empirical Verification Scorecard](./docs/assets/benchmark-scorecard.svg)

---

## 🧟 The Everyday Villain: "Zombie Spec Drift"

Kiro's superpower is **Spec-Driven Development (SDD)**: you define crisp **EARS** requirements (`WHEN ... THE SYSTEM SHALL ...`) in `.kiro/specs/<feature>/requirements.md` and `Correctness Properties` in `design.md`.

**Why specs rot on Day 2:** Markdown specs do not compile. At 4:55 PM on Friday, an engineer or an autonomous coding agent fixes an `AccessDenied` bug or speeds up a payment webhook by editing `apps/**` directly—injecting `"Action": "*"` into AWS IAM, dropping webhook `eventId` deduplication, or dumping `AWS_SECRET_ACCESS_KEY` into debug logs—while `.kiro/specs/` still claims every invariant holds.

**SpecForge makes `.kiro/specs/` executable.** It stitches five seemingly incompatible paradigms into one zero-dependency skeleton:
1. **EARS Markdown-to-Spec-IR Compiler** ([`ears-compiler.mjs`](packages/specforge-core/src/ears-compiler.mjs)) — Parses `.kiro/specs/*/requirements.md`, `design.md` Correctness Properties, and `tasks.md` into deterministic `SHA-256` Spec-IR graphs and enforces fail-closed 1-to-1 binding between spec requirements and runtime checks.
2. **Seeded Shrinking Property-Based Fuzzer** ([`pbt-fuzzer.mjs`](packages/specforge-core/src/pbt-fuzzer.mjs)) — Runs `250+` seeded adversarial inputs per property (`mulberry32` PRNG) and deterministically shrinks failing traces by **`76%–85%`** down to the minimal reproducible counterexample in `~80ms` per isolated worker.
3. **Kernel-Restricted (`node --permission`) Canary Honeypot Sandbox** ([`sandbox-race.mjs`](packages/specforge-core/src/sandbox-race.mjs)) — Executes untrusted mutants vs. guarded builds side-by-side inside `node --permission` subprocesses (blocking `child_process`, `worker_threads`, filesystem writes, and outside host reads) seeded with decoy secrets (`AKIA_CANARY_KIRO_9921`, `sk_live_canary_kiroween_8842`) and a full-stream/socket sinkhole (`0.00%` host credential bleed).
4. **Dual-Transport MCP Server (`stdio` Content-Length/JSONL + Streamable HTTP `/mcp`)** ([`mcp-dispatcher.mjs`](mcp-server/mcp-dispatcher.mjs)) — Exposes 7 live verification, shrinking, and Kiro Crew tools natively to Kiro IDE/CLI (`.kiro/settings/mcp.json`) and HTTP MCP clients (`POST /mcp`).
5. **RFC 8032 `Ed25519` + `SHA-256` Spec-Lock Receipts** ([`attestation.mjs`](packages/specforge-core/src/attestation.mjs)) — Signs canonical `(specSha256, codeSha256, seed, totalPbtRuns, verdict)` receipts under a pinned workspace authority keypair with live 1-byte tamper detection in the browser.

---

## 🦴 Skeleton Crew Architecture: One Lean Skeleton, Two Distinct Live Applications

`packages/specforge-core/` is 100% domain-agnostic (`0` imports from `apps/*`, verified on every test run) and powers **two completely different production domains**:

| Component | Folder | Domain & State Model | Drift Caught & Shrunk Counterexample |
| :--- | :--- | :--- | :--- |
| **Skeleton Foundation** | [`packages/specforge-core/`](packages/specforge-core/) | Zero-dependency EARS compiler, shrinking PBT engine, `node --permission` Canary sandbox, Kiro Crew DAG runner & `Ed25519` signer | Enforces `0` app coupling via `tests/contracts.test.mjs` |
| **App #1: IAM Necromancer** | [`apps/iam-necromancer/`](apps/iam-necromancer/) | **Cloud Security (Stateless Policy AST):** Standard AWS IAM `"Statement"` least-privilege, Explicit Deny precedence, `aws:PrincipalOrgID` tenant isolation | Catches `0/4` mutant failures: wildcard `Action: "*"` escalation + `AKIA_CANARY_KIRO_9921` debug leak; shrinks 6-statement policy by **`-81.9%`** |
| **App #2: Webhook Ossuary** | [`apps/webhook-ossuary/`](apps/webhook-ossuary/) | **FinTech Ledger (`BigInt` Stateful Stream):** Idempotent gateway retries, out-of-order refunds, `payout.settled`, `$100M+` `BigInt` cent conservation | Catches `0/4` mutant failures: duplicate retry inflation + IEEE-754 float cent bleed + `sk_live_canary_kiroween_8842` leak; shrinks 9-event storm by **`-78.6%`** |

![SpecForge Dual-Theme Cockpit — Obsidian Spectral Dark](./cover_dark.png)

### Add Application #3 on the Skeleton in `<25` Lines
Any new service plugs into `packages/specforge-core` with zero changes to the compiler, fuzzer, Canary sandbox, or `Ed25519` signer:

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

SpecForge is both **built with Kiro** and **executes its own `.kiro/` directory at runtime**:

```text
.kiro/
├── specs/                        # 5 Complete EARS + Correctness-Property Specs (19 EARS, 18 Properties)
│   ├── specforge-core/           # Skeleton compiler, shrinking fuzzer, Canary sandbox & Ed25519
│   ├── iam-necromancer/          # App #1: Cloud IAM least-privilege & tenant org boundary
│   ├── webhook-ossuary/          # App #2: Idempotent payment webhooks & BigInt cent conservation
│   ├── mcp-control-plane/        # Dual-transport stdio + Streamable HTTP (/mcp) JSON-RPC 2.0
│   └── executive-cockpit/        # Dual-theme 100vh zero-scroll workbench & tamper verifier
├── steering/                     # 4 Context-Aware Steering Rules (always + fileMatch + manual)
│   ├── product.md                # inclusion: always — Zombie Spec Drift mission & 2-app architecture
│   ├── architecture.md           # inclusion: always — Pure skeleton seam, <600L modularity, honest telemetry
│   ├── spec-first-guard.md       # inclusion: fileMatch ("apps/**/*.mjs") — Enforces EARS sync on app edits
│   └── autopsy-heal.md           # inclusion: manual (/autopsy-heal) — Shrunk counterexample repair loop
├── hooks/                        # 4 Executable v1 Event Hooks
│   ├── post-save-spec-compile.json   # PostFileSave on .kiro/specs/**/*.md -> node cli.mjs compile --strict
│   ├── post-save-drift-gate.json     # PostFileSave on (packages|apps)/**/*.mjs -> node cli.mjs verify --strict
│   ├── pre-tool-canary-shield.json   # PreToolUse -> node cli.mjs hook-guard pre-tool
│   └── session-stop-attest.json      # Stop -> node cli.mjs attest (signs Ed25519 receipt)
├── settings/
│   └── mcp.json                  # Registers local stdio MCP server (mcp-server/index.mjs)
├── agents/                       # Kiro Crew specialized agents (compiler, drift-breaker, patch-surgeon)
└── workflows/
    └── autonomous-spec-audit.yaml # Executable Kiro Crew parallel branch-and-join DAG (npm run crew)
```

### Connect via MCP
- **Kiro IDE / Kiro CLI (`stdio`):** Automatically loaded via [`.kiro/settings/mcp.json`](.kiro/settings/mcp.json) (supports both `Content-Length` LSP framing and newline-delimited JSON-RPC 2.0).
- **Streamable HTTP (`POST /mcp`):** Live JSON-RPC 2.0 endpoint served at `http://127.0.0.1:4590/mcp`.

---

## 📊 Documentation & Engineering Logs
- [**`docs/BUILD_LOG.md`**](docs/BUILD_LOG.md) — Measured cold-boot timings, `node --permission` Canary isolation trade-offs, and shrinking PRNG benchmarks.
- [**`docs/REVIEW.md`**](docs/REVIEW.md) — Multi-round adversarial Clean-Room review findings and verified fixes.

## 📄 License
Released under the [MIT License](LICENSE) — Copyright (c) 2026 ZeroBleed Systems (Cuyo Labs).
