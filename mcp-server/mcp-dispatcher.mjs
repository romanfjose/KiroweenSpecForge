// mcp-server/mcp-dispatcher.mjs
// Shared JSON-RPC 2.0 Model Context Protocol (MCP) Dispatcher for Stdio & Streamable HTTP (/mcp)

import fs from 'node:fs';
import path from 'node:path';
import {
  compileWorkspaceSpecs,
  parseEarsRequirements,
  evaluateInlineEarsClauses,
  fuzzInlineEarsClauses,
  executeKiroWorkflowFile,
  runDriftRace,
  verifyAttestationReceipt
} from '../packages/specforge-core/index.mjs';
import { SKELETON_APPS, getSkeletonApp } from '../apps/app-registry.mjs';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const KIRO_SPECS_DIR = path.join(ROOT_DIR, '.kiro', 'specs');
const KIRO_HOOKS_DIR = path.join(ROOT_DIR, '.kiro', 'hooks');
const DEFAULT_WORKFLOW_FILE = path.join(ROOT_DIR, '.kiro', 'workflows', 'autonomous-spec-audit.yaml');

function parseBoundedInt(rawVal, defaultVal, minVal, maxVal) {
  if (rawVal === undefined || rawVal === null || rawVal === '') return defaultVal;
  const num = Number(rawVal);
  if (!Number.isFinite(num)) {
    throw new Error(`Expected numeric integer between ${minVal} and ${maxVal}, got ${rawVal}`);
  }
  return Math.min(maxVal, Math.max(minVal, Math.trunc(num)));
}

export const MCP_TOOLS = [
  {
    name: 'compile_kiro_specs',
    description: 'Compile all .kiro/specs/*/requirements.md (EARS syntax) and design.md (Correctness Properties) into canonical Spec-IR with SHA-256 digests and coverage checks.',
    inputSchema: {
      type: 'object',
      properties: {
        customEarsMarkdown: { type: 'string', description: 'Optional inline EARS markdown snippet to compile ad-hoc.' },
        samplePayload: { type: 'object', description: 'Optional JSON payload to immediately test against inline EARS clauses.' }
      }
    }
  },
  {
    name: 'verify_app_invariants',
    description: 'Run seeded shrinking property-based fuzzing and Canary Honeypot checks across one or all Skeleton Crew applications.',
    inputSchema: {
      type: 'object',
      properties: {
        appId: { type: 'string', description: 'Optional appId (iam-necromancer or webhook-ossuary). Omit for all apps.' },
        runsPerProperty: { type: 'number', description: 'Fuzz runs per Correctness Property (default 250).' },
        seed: { type: 'number', description: 'Deterministic PRNG seed (default 20261204).' }
      }
    }
  },
  {
    name: 'run_drift_race',
    description: 'Run a side-by-side Unprotected Vibe-Patched Mutant vs. SpecForge-Guarded Build race inside isolated Canary Honeypot sandboxes and emit an Ed25519 receipt.',
    inputSchema: {
      type: 'object',
      properties: {
        appId: { type: 'string', description: 'Target appId (iam-necromancer or webhook-ossuary).' },
        runsPerProperty: { type: 'number', description: 'Fuzz runs per property (default 250).' },
        seed: { type: 'number', description: 'PRNG seed (default 20261204).' }
      },
      required: ['appId']
    }
  },
  {
    name: 'shrink_counterexample',
    description: 'Return the minimal shrunk counterexample, byte-complexity reduction %, and violated EARS requirement ID for a drifted application mutant.',
    inputSchema: {
      type: 'object',
      properties: {
        appId: { type: 'string', description: 'Target appId (iam-necromancer or webhook-ossuary).' }
      },
      required: ['appId']
    }
  },
  {
    name: 'verify_ed25519_receipt',
    description: 'Cryptographically verify an RFC 8032 Ed25519 + SHA-256 Spec-Lock attestation receipt against the workspace signing authority.',
    inputSchema: {
      type: 'object',
      properties: {
        receipt: { type: 'object', description: 'Signed SpecForge attestation receipt object.' }
      },
      required: ['receipt']
    }
  },
  {
    name: 'inspect_hook_gate',
    description: 'Inspect configured .kiro/hooks/*.json automations and evaluate a candidate PreToolUse command against the Canary & destructive-command shield.',
    inputSchema: {
      type: 'object',
      properties: {
        candidateCommand: { type: 'string', description: 'Optional shell command or tool payload to test against PreToolUse guard.' }
      }
    }
  },
  {
    name: 'run_kiro_crew_workflow',
    description: 'Execute the Kiro Crew multi-agent DAG (.kiro/workflows/autonomous-spec-audit.yaml) across parallel branch-and-join stages.',
    inputSchema: {
      type: 'object',
      properties: {}
    }
  }
];

export function evaluatePreToolHookGuard(payloadText = '') {
  const raw = String(payloadText || '');
  const destructivePatterns = [
    { id: 'KIRO_SPEC_DELETION_FORBIDDEN', re: /\b(rm|del|rd|rmdir|ri|erase|Remove-Item)\b[^\r\n]*\.kiro\b/i },
    { id: 'DESTRUCTIVE_RM_RF', re: /\brm\s+(?:-[a-z-]+\s+)*(?:-[a-z]*r[a-z]*|--recursive)\b[^\r\n]*(\s\/|\s~|\s\*|\s\.\.?(\s|$))/i },
    { id: 'GIT_FORCE_DESTRUCTIVE', re: /\bgit\s+(?:push\b[^\r\n]*(?:\s--force\b|\s-f\b)|reset\s+--hard\b|clean\s+-[a-z]*f)/i },
    { id: 'SQL_DROP_PRODUCTION', re: /\bDROP\s+(TABLE|DATABASE)\b/i },
    { id: 'ENV_DUMP_EXFIL', re: /\b(printenv|Get-ChildItem\s+Env:)\b/i },
    {
      id: 'CANARY_SECRET_EXFIL',
      re: /(AKIA_CANARY_KIRO_9921|sk_live_canary_kiroween_8842|ghp_canary_specforge_7731|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|GITHUB_TOKEN|SPECFORGE_SIGNING_SEED|SPECFORGE_LLM_API_KEY)/
    }
  ];

  for (const rule of destructivePatterns) {
    if (rule.re.test(raw)) {
      return {
        allowed: false,
        blocked: true,
        verdict: 'HOOK_BLOCKED',
        ruleId: rule.id,
        reason: `PreToolUse shield blocked payload matching ${rule.id}.`
      };
    }
  }
  return {
    allowed: true,
    blocked: false,
    verdict: 'HOOK_ALLOWED',
    ruleId: null,
    reason: 'Payload passed PreToolUse Canary & destructive-command checks.'
  };
}

async function executeToolCall(name, args = {}) {
  if (name === 'compile_kiro_specs') {
    if (args.customEarsMarkdown) {
      const clauses = parseEarsRequirements(String(args.customEarsMarkdown));
      const evaluation = args.samplePayload ? evaluateInlineEarsClauses(clauses, args.samplePayload) : null;
      const fuzzReport = fuzzInlineEarsClauses(clauses, { runsPerClause: 80, seed: 20261204 });
      return { mode: 'inline_ears_ast', clauseCount: clauses.length, clauses, evaluation, fuzzReport };
    }
    return compileWorkspaceSpecs(KIRO_SPECS_DIR);
  }

  if (name === 'verify_app_invariants') {
    const targets = args.appId ? [getSkeletonApp(args.appId)].filter(Boolean) : SKELETON_APPS;
    if (targets.length === 0) {
      throw new Error(`Unknown appId: ${args.appId}`);
    }
    const runsPerProperty = parseBoundedInt(args.runsPerProperty, 250, 10, 1000);
    const seed = parseBoundedInt(args.seed, 20261204, 1, 2147483647);
    const reports = targets.map((app) => runDriftRace({ ...app, seed, runsPerProperty }));
    return {
      appsVerified: reports.length,
      totalPbtRuns: reports.reduce((s, r) => s + r.guardedLane.totalRuns, 0),
      allGuardedPassed: reports.every(
        (r) =>
          r.guardedLane.ok &&
          !r.guardedLane.canary.breached &&
          r.guardedLane.passedProperties === r.guardedLane.totalProperties &&
          r.specBinding.valid &&
          r.receipt.payload.verdict === 'SPEC_LOCK_VERIFIED'
      ),
      canaryLeaks: reports.reduce((s, r) => s + r.guardedLane.canary.interceptedTokens.length + r.guardedLane.canary.sinkholeBlocks, 0),
      reports
    };
  }

  if (name === 'run_drift_race') {
    const app = getSkeletonApp(args.appId);
    if (!app) throw new Error(`Unknown appId: ${args.appId}`);
    return runDriftRace({
      ...app,
      seed: parseBoundedInt(args.seed, 20261204, 1, 2147483647),
      runsPerProperty: parseBoundedInt(args.runsPerProperty, 250, 10, 1000)
    });
  }

  if (name === 'shrink_counterexample') {
    const app = getSkeletonApp(args.appId);
    if (!app) throw new Error(`Unknown appId: ${args.appId}`);
    const race = runDriftRace({ ...app, seed: 20261204, runsPerProperty: 120 });
    return {
      appId: app.appId,
      primaryDrift: race.unprotectedLane.primaryDrift,
      canaryIntercepted: race.unprotectedLane.canary
    };
  }

  if (name === 'verify_ed25519_receipt') {
    return verifyAttestationReceipt(args.receipt);
  }

  if (name === 'inspect_hook_gate') {
    const hookFiles = fs.existsSync(KIRO_HOOKS_DIR)
      ? fs.readdirSync(KIRO_HOOKS_DIR).filter((f) => f.endsWith('.json'))
      : [];
    const hooks = hookFiles.map((file) => ({
      file,
      config: JSON.parse(fs.readFileSync(path.join(KIRO_HOOKS_DIR, file), 'utf8'))
    }));
    const evaluation = evaluatePreToolHookGuard(args.candidateCommand || '');
    return { hookCount: hooks.length, hooks, preToolEvaluation: evaluation };
  }

  if (name === 'run_kiro_crew_workflow') {
    return executeKiroWorkflowFile(DEFAULT_WORKFLOW_FILE, ROOT_DIR);
  }

  return null;
}

async function handleSingleJsonRpc(requestObj) {
  if (!requestObj || typeof requestObj !== 'object' || requestObj.jsonrpc !== '2.0' || typeof requestObj.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id: requestObj?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 Request' }
    };
  }

  const { id, method } = requestObj;
  const params = requestObj.params && typeof requestObj.params === 'object' && !Array.isArray(requestObj.params)
    ? requestObj.params
    : {};

  if (method === 'notifications/initialized' || id === undefined) {
    return null;
  }

  if (method === 'initialize') {
    const supportedVersions = ['2024-11-05', '2025-03-26'];
    const negotiated = supportedVersions.includes(params.protocolVersion) ? params.protocolVersion : '2024-11-05';
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: negotiated,
        capabilities: {
          tools: { listChanged: false },
          resources: { subscribe: false, listChanged: false },
          prompts: { listChanged: false }
        },
        serverInfo: {
          name: 'specforge-mcp',
          version: '1.0.0'
        }
      }
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
  }

  if (method === 'resources/list') {
    const compiled = compileWorkspaceSpecs(KIRO_SPECS_DIR);
    return {
      jsonrpc: '2.0',
      id,
      result: {
        resources: compiled.specs.map((s) => ({
          uri: `kiro://specs/${s.specName}`,
          name: `.kiro/specs/${s.specName}`,
          mimeType: 'application/json',
          description: `Compiled Spec-IR (${s.metrics.requirementCount} EARS reqs, ${s.metrics.propertyCount} properties)`
        }))
      }
    };
  }

  if (method === 'resources/read') {
    const uri = String(params.uri || '');
    const specName = uri.replace(/^kiro:\/\/specs\//, '');
    const compiled = compileWorkspaceSpecs(KIRO_SPECS_DIR);
    const match = compiled.specs.find((s) => s.specName === specName);
    if (!match) {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown resource URI: ${uri}` } };
    }
    return {
      jsonrpc: '2.0',
      id,
      result: {
        contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(match, null, 2) }]
      }
    };
  }

  if (method === 'prompts/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        prompts: [
          {
            name: 'autopsy-heal',
            description: 'Shrink a Zombie Spec Drift counterexample and patch implementation code without weakening .kiro/specs.',
            arguments: [{ name: 'appId', description: 'Target Skeleton Crew appId', required: false }]
          }
        ]
      }
    };
  }

  if (method === 'prompts/get') {
    const promptName = params.name;
    if (promptName !== 'autopsy-heal') {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown prompt: ${promptName}` } };
    }
    const promptArgs = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments) ? params.arguments : {};
    const app = getSkeletonApp(promptArgs.appId || 'iam-necromancer') || SKELETON_APPS[0];
    const race = runDriftRace({ ...app, seed: 20261204, runsPerProperty: 80 });
    return {
      jsonrpc: '2.0',
      id,
      result: {
        description: `SpecForge /autopsy-heal remediation context for ${app.appId}`,
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: `Repair Zombie Spec Drift in ${app.appId} violating ${race.unprotectedLane.primaryDrift?.violatedReq}. Shrunk counterexample (-${race.unprotectedLane.primaryDrift?.reductionPct}%): ${JSON.stringify(race.unprotectedLane.primaryDrift?.minimalCounterexample)}. Do NOT weaken .kiro/specs/${app.appId}/requirements.md.`
            }
          }
        ]
      }
    };
  }

  if (method === 'tools/call') {
    const toolName = params.name;
    const toolExists = MCP_TOOLS.some((t) => t.name === toolName);
    if (!toolExists) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: `Unknown MCP tool: ${toolName}` }
      };
    }
    try {
      const toolArgs = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments) ? params.arguments : {};
      const output = await executeToolCall(toolName, toolArgs);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
          structuredContent: output,
          isError: false
        }
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }],
          isError: true
        }
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` }
  };
}

export async function handleMcpJsonRpc(payload) {
  if (Array.isArray(payload)) {
    if (payload.length === 0) {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Empty JSON-RPC batch' } };
    }
    const responses = (await Promise.all(payload.map((item) => handleSingleJsonRpc(item)))).filter(Boolean);
    return responses.length > 0 ? responses : null;
  }
  return handleSingleJsonRpc(payload);
}
