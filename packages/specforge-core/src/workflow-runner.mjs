// packages/specforge-core/src/workflow-runner.mjs
// Zero-Dependency Kiro Crew Declarative Workflow (.kiro/workflows/*.yaml) Parser & Parallel DAG Executor

import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';

export function parseKiroWorkflowYaml(yamlText) {
  const lines = String(yamlText || '').replace(/\r\n/g, '\n').split('\n');
  const workflow = { version: '1.0', name: 'unnamed', description: '', steps: [] };
  let currentStep = null;
  let currentBranchItem = null;
  let inBranch = false;

  for (const rawLine of lines) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
    const indent = rawLine.match(/^\s*/)[0].length;
    const trimmed = rawLine.trim();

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
      continue;
    }

    if (!currentStep) continue;

    if (indent === 4) {
      if (trimmed === 'branch:') {
        inBranch = true;
        currentBranchItem = null;
        continue;
      }
      if (!trimmed.startsWith('-')) {
        inBranch = false;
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

    if (inBranch && indent === 6 && trimmed.startsWith('- id:')) {
      currentBranchItem = { id: trimmed.slice(5).trim(), agent: null, command: null };
      currentStep.branch.push(currentBranchItem);
      continue;
    }

    if (inBranch && currentBranchItem && indent === 8) {
      const kv = /^([a-zA-Z0-9_]+):\s*(.*)$/.exec(trimmed);
      if (kv) {
        currentBranchItem[kv[1]] = kv[2].replace(/^["']|["']$/g, '');
      }
    }
  }

  return workflow;
}

function runShellStep(stepObj, cwd) {
  return new Promise((resolve) => {
    const startedAt = performance.now();
    const parts = String(stepObj.command || '').trim().split(/\s+/).filter(Boolean);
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

    const finish = (code, outText, errText) => {
      if (settled) return;
      settled = true;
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

    const outChunks = [];
    const errChunks = [];
    child.stdout.on('data', (c) => outChunks.push(c));
    child.stderr.on('data', (c) => errChunks.push(c));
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

export async function executeKiroWorkflowFile(workflowPath, cwd = path.dirname(path.dirname(path.dirname(workflowPath)))) {
  const absPath = path.resolve(workflowPath);
  const rawYaml = fs.readFileSync(absPath, 'utf8');
  const parsed = parseKiroWorkflowYaml(rawYaml);
  const startedAt = performance.now();
  const stepResults = [];
  const completedStepIds = new Set();
  let allPassed = true;

  for (const step of parsed.steps) {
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
    }
    if (!allPassed) break;
  }

  return {
    ok: allPassed,
    workflowName: parsed.name,
    version: parsed.version,
    totalDurationMs: Number((performance.now() - startedAt).toFixed(1)),
    stepCount: stepResults.length,
    steps: stepResults
  };
}
