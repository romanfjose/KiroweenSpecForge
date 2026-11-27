// packages/specforge-core/src/workflow-runner.mjs
// Zero-Dependency Kiro Crew Declarative Workflow (.kiro/workflows/*.yaml) Parser & Topological Parallel DAG Executor

import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';

function stripUnquotedYamlComment(line) {
  let inQuote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if ((ch === '"' || ch === "'") && line[i - 1] !== '\\') {
      if (inQuote === ch) inQuote = null;
      else if (!inQuote) inQuote = ch;
    } else if (ch === '#' && !inQuote && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line;
}

export function tokenizeCommandArgs(cmdText) {
  const args = [];
  const src = String(cmdText || '').trim();
  let cur = '';
  let quote = null;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (quote) {
      if (ch === '\\' && i + 1 < src.length) {
        i++;
        cur += src[i];
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        args.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) args.push(cur);
  return args;
}

export function parseKiroWorkflowYaml(yamlText) {
  const lines = String(yamlText || '').replace(/\r\n/g, '\n').split('\n');
  const workflow = { version: '1.0', name: 'unnamed', description: '', steps: [] };
  let currentStep = null;
  let currentBranchItem = null;
  let inBranch = false;
  let inDependsList = false;

  for (const rawLine of lines) {
    const cleanLine = stripUnquotedYamlComment(rawLine);
    if (!cleanLine.trim()) continue;
    const indent = cleanLine.match(/^\s*/)[0].length;
    const trimmed = cleanLine.trim();

    if (indent === 0) {
      const m = /^([a-zA-Z0-9_]+):\s*(.*)$/.exec(trimmed);
      if (m && m[1] !== 'steps') {
        workflow[m[1]] = m[2].replace(/^["']|["']$/g, '');
      }
      continue;
    }

    if (indent === 2 && trimmed.startsWith('- id:')) {
      currentStep = {
        id: trimmed.slice(5).trim(),
        agent: null,
        command: null,
        dependsOn: [],
        branch: []
      };
      workflow.steps.push(currentStep);
      currentBranchItem = null;
      inBranch = false;
      inDependsList = false;
      continue;
    }

    if (!currentStep) continue;

    if (indent === 4) {
      if (trimmed === 'branch:') {
        inBranch = true;
        inDependsList = false;
        currentBranchItem = null;
        continue;
      }
      if (trimmed === 'dependsOn:') {
        inDependsList = true;
        inBranch = false;
        continue;
      }
      if (!trimmed.startsWith('-')) {
        inBranch = false;
        inDependsList = false;
        const kv = /^([a-zA-Z0-9_]+):\s*(.*)$/.exec(trimmed);
        if (kv) {
          const [, k, v] = kv;
          if (k === 'dependsOn') {
            currentStep.dependsOn = v.replace(/^\[|\]$/g, '').split(',').map((s) => s.trim()).filter(Boolean);
          } else if (v) {
            currentStep[k] = v.replace(/^["']|["']$/g, '');
          }
        }
      }
      continue;
    }

    if (inDependsList && indent >= 6 && trimmed.startsWith('- ')) {
      currentStep.dependsOn.push(trimmed.slice(2).trim());
      continue;
    }

    if (inBranch && indent === 6 && trimmed.startsWith('- id:')) {
      currentBranchItem = { id: trimmed.slice(5).trim(), agent: null, command: null };
      currentStep.branch.push(currentBranchItem);
      continue;
    }

    if (inBranch && currentBranchItem && indent >= 8) {
      const kv = /^([a-zA-Z0-9_]+):\s*(.*)$/.exec(trimmed);
      if (kv) {
        currentBranchItem[kv[1]] = kv[2].replace(/^["']|["']$/g, '');
      }
    }
  }

  return workflow;
}

function runShellStep(stepObj, cwd, timeoutMs = 30000) {
  return new Promise((resolve) => {
    const startedAt = performance.now();
    const parts = tokenizeCommandArgs(stepObj.command);
    if (parts.length === 0) {
      resolve({
        id: stepObj.id,
        agent: stepObj.agent,
        command: '',
        exitCode: 1,
        ok: false,
        durationMs: 0,
        stdoutPreview: '',
        stderrPreview: 'EMPTY_STEP_COMMAND'
      });
      return;
    }

    const bin = parts[0] === 'node' ? process.execPath : parts[0];
    const args = parts.slice(1);
    let settled = false;
    let timer = null;

    const finish = (code, outText, errText) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve({
        id: stepObj.id,
        agent: stepObj.agent,
        command: stepObj.command,
        exitCode: code,
        ok: code === 0,
        durationMs: Number((performance.now() - startedAt).toFixed(1)),
        stdoutPreview: outText.slice(0, 320),
        stderrPreview: errText.slice(0, 240)
      });
    };

    let child;
    try {
      child = spawn(bin, args, {
        cwd,
        env: process.env,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true
      });
    } catch (spawnErr) {
      finish(127, '', `SPAWN_THROW: ${spawnErr.message}`);
      return;
    }

    timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      finish(124, '', `STEP_TIMEOUT_EXCEEDED (${timeoutMs}ms)`);
    }, timeoutMs);

    const outChunks = [];
    const errChunks = [];
    let totalBytes = 0;
    const MAX_BYTES = 2 * 1024 * 1024;

    child.stdout.on('data', (c) => {
      if (totalBytes < MAX_BYTES) {
        outChunks.push(c);
        totalBytes += c.length;
      }
    });
    child.stderr.on('data', (c) => {
      if (totalBytes < MAX_BYTES) {
        errChunks.push(c);
        totalBytes += c.length;
      }
    });
    child.on('error', (err) => {
      finish(127, '', `SPAWN_ERROR: ${err.message}`);
    });
    child.on('close', (code) => {
      finish(
        code ?? 1,
        Buffer.concat(outChunks).toString('utf8').trim(),
        Buffer.concat(errChunks).toString('utf8').trim()
      );
    });
  });
}

function sortStepsTopologically(steps) {
  const byId = new Map(steps.map((s) => [s.id, s]));
  const visited = new Set();
  const visiting = new Set();
  const ordered = [];

  function visit(step) {
    if (visited.has(step.id)) return;
    if (visiting.has(step.id)) return; // Cycle handled downstream by unmet dependency check
    visiting.add(step.id);
    for (const depId of step.dependsOn || []) {
      const dep = byId.get(depId);
      if (dep) visit(dep);
    }
    visiting.delete(step.id);
    visited.add(step.id);
    ordered.push(step);
  }

  for (const s of steps) visit(s);
  return ordered;
}

export async function executeKiroWorkflowFile(workflowPath, cwd = path.dirname(path.dirname(path.dirname(workflowPath)))) {
  const absPath = path.resolve(workflowPath);
  const rawYaml = fs.readFileSync(absPath, 'utf8');
  const parsed = parseKiroWorkflowYaml(rawYaml);
  const orderedSteps = sortStepsTopologically(parsed.steps);
  const startedAt = performance.now();
  const stepResults = [];
  const completedStepIds = new Set();
  let allPassed = true;

  for (const step of orderedSteps) {
    const missingDeps = (step.dependsOn || []).filter((depId) => !completedStepIds.has(depId));
    if (missingDeps.length > 0) {
      allPassed = false;
      stepResults.push({
        id: step.id,
        mode: 'dependency_blocked',
        dependsOn: step.dependsOn,
        ok: false,
        durationMs: 0,
        error: `UNMET_DEPENDENCY: [${missingDeps.join(', ')}]`
      });
      break;
    }

    if (step.branch && step.branch.length > 0) {
      const branchStarted = performance.now();
      const branchRuns = await Promise.all(step.branch.map((b) => runShellStep(b, cwd)));
      const branchOk = branchRuns.every((r) => r.ok);
      if (branchOk) completedStepIds.add(step.id);
      else allPassed = false;
      stepResults.push({
        id: step.id,
        mode: 'parallel_branch',
        dependsOn: step.dependsOn,
        ok: branchOk,
        durationMs: Number((performance.now() - branchStarted).toFixed(1)),
        branches: branchRuns
      });
    } else if (step.command) {
      const single = await runShellStep(step, cwd);
      if (single.ok) completedStepIds.add(step.id);
      else allPassed = false;
      stepResults.push({
        ...single,
        mode: 'sequential_step',
        dependsOn: step.dependsOn
      });
    } else {
      allPassed = false;
      stepResults.push({
        id: step.id,
        mode: 'invalid_empty_step',
        dependsOn: step.dependsOn,
        ok: false,
        durationMs: 0,
        error: 'STEP_MISSING_COMMAND_AND_BRANCH'
      });
    }
    if (!allPassed) break;
  }

  return {
    ok: allPassed && orderedSteps.length > 0,
    workflowName: parsed.name,
    version: parsed.version,
    totalDurationMs: Number((performance.now() - startedAt).toFixed(1)),
    stepCount: stepResults.length,
    steps: stepResults
  };
}
