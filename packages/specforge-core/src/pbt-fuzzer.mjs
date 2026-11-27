// packages/specforge-core/src/pbt-fuzzer.mjs
// Seeded Deterministic Property-Based Testing (PBT) Runner & Crash-Safe Counterexample Shrinker

export function createMulberry32(seed = 20261204) {
  const parsedSeed = Number(seed);
  let state = ((Number.isFinite(parsedSeed) ? parsedSeed : 20261204) >>> 0) || 1;
  function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  return {
    next,
    int(min, max) {
      return Math.floor(next() * (max - min + 1)) + min;
    },
    pick(items) {
      if (!Array.isArray(items) || items.length === 0) {
        throw new Error('PBT_PICK_EMPTY: Cannot pick from empty array');
      }
      return items[Math.floor(next() * items.length)];
    },
    bool(probabilityTrue = 0.5) {
      return next() < probabilityTrue;
    }
  };
}

export function measureInputComplexity(value) {
  return Buffer.byteLength(JSON.stringify(value ?? null), 'utf8');
}

function safeCallPredicate(predicate, input, fallbackReq = 'UNKNOWN') {
  try {
    return predicate(structuredClone(input));
  } catch (err) {
    return {
      pass: false,
      reason: `RUNTIME_CRASH: ${err.message}`,
      violatedReq: fallbackReq
    };
  }
}

export function shrinkCounterexample({
  failingInput,
  shrinkCandidates,
  predicate,
  initialFailure = null,
  maxShrinkRounds = 48
}) {
  let current = structuredClone(failingInput);
  let currentFailure = initialFailure || safeCallPredicate(predicate, current);
  let currentComplexity = measureInputComplexity(current);
  const initialComplexity = currentComplexity;
  let shrinkSteps = 0;

  if (typeof shrinkCandidates !== 'function') {
    return {
      initialInput: failingInput,
      shrunkInput: current,
      initialComplexity,
      shrunkComplexity: currentComplexity,
      reductionPct: 0,
      shrinkSteps: 0,
      failure: currentFailure
    };
  }

  for (let round = 0; round < maxShrinkRounds; round++) {
    const candidates = shrinkCandidates(current) || [];
    let improved = false;
    for (const candidate of candidates) {
      const candidateComplexity = measureInputComplexity(candidate);
      if (candidateComplexity >= currentComplexity) continue;
      const check = safeCallPredicate(predicate, candidate, currentFailure?.violatedReq || 'UNKNOWN');
      if (check && check.pass === false) {
        current = structuredClone(candidate);
        currentFailure = check;
        currentComplexity = candidateComplexity;
        shrinkSteps++;
        improved = true;
        break;
      }
    }
    if (!improved) break;
  }

  const reductionPct = initialComplexity > 0
    ? Number((((initialComplexity - currentComplexity) / initialComplexity) * 100).toFixed(1))
    : 0;

  return {
    initialInput: failingInput,
    shrunkInput: current,
    initialComplexity,
    shrunkComplexity: currentComplexity,
    reductionPct,
    shrinkSteps,
    failure: currentFailure
  };
}

export function runPropertyFuzzer({
  properties,
  generateInput,
  shrinkInput,
  evaluateHandler,
  captureTelemetryDelta = null,
  seed = 20261204,
  runsPerProperty = 250
}) {
  const safeRuns = Number(runsPerProperty);
  if (!Number.isInteger(safeRuns) || safeRuns < 1) {
    throw new Error(`PBT_INVALID_RUN_COUNT: runsPerProperty must be an integer >= 1 (received ${runsPerProperty})`);
  }
  const safeSeed = Number.isFinite(Number(seed)) ? Math.trunc(Number(seed)) : 20261204;

  const startedAt = performance.now();
  const propertyReports = [];
  let totalRuns = 0;
  let failedProperties = 0;

  for (let pIdx = 0; pIdx < properties.length; pIdx++) {
    const prop = properties[pIdx];
    const rng = createMulberry32((safeSeed + (pIdx + 1) * 7919) >>> 0);
    const defaultReq = prop.coveredRequirements?.[0] || 'REQ-UNKNOWN';
    let firstFailure = null;
    let runsExecuted = 0;

    const testCandidate = (candidate) => {
      const beforeSnap = typeof captureTelemetryDelta === 'function' ? captureTelemetryDelta() : null;
      const output = evaluateHandler(structuredClone(candidate));
      if (output && typeof output.then === 'function') {
        throw new Error('PBT_ASYNC_HANDLER_UNSUPPORTED: Synchronous deterministic handler required');
      }
      const afterSnap = typeof captureTelemetryDelta === 'function' ? captureTelemetryDelta(beforeSnap) : { logs: [], sinkhole: [] };
      return prop.check(candidate, output, afterSnap);
    };

    for (let runIdx = 0; runIdx < safeRuns; runIdx++) {
      runsExecuted++;
      totalRuns++;
      const sample = structuredClone(generateInput(rng, runIdx, prop.id));
      const verdict = safeCallPredicate(testCandidate, sample, defaultReq);
      if (!verdict || verdict.pass === false) {
        const shrunk = shrinkCounterexample({
          failingInput: sample,
          shrinkCandidates: shrinkInput,
          predicate: testCandidate,
          initialFailure: verdict
        });
        firstFailure = {
          failedOnRun: runIdx + 1,
          violatedReq: shrunk.failure?.violatedReq || defaultReq,
          reason: shrunk.failure?.reason || 'Property falsified',
          impactSummary: shrunk.failure?.impactSummary || shrunk.failure?.reason || 'Invariant breached',
          initialComplexityBytes: shrunk.initialComplexity,
          shrunkComplexityBytes: shrunk.shrunkComplexity,
          reductionPct: shrunk.reductionPct,
          shrinkSteps: shrunk.shrinkSteps,
          minimalCounterexample: shrunk.shrunkInput,
          initialSample: shrunk.initialInput
        };
        break;
      }
    }

    if (firstFailure) failedProperties++;
    propertyReports.push({
      propertyId: prop.id,
      title: prop.title,
      coveredRequirements: prop.coveredRequirements || [],
      status: firstFailure ? 'FAILED_DRIFT' : 'PASSED',
      runsExecuted,
      counterexample: firstFailure
    });
  }

  const durationMs = Number((performance.now() - startedAt).toFixed(2));
  return {
    seed: safeSeed,
    runsPerProperty: safeRuns,
    totalRuns,
    passedProperties: properties.length - failedProperties,
    failedProperties,
    allPassed: failedProperties === 0 && totalRuns >= properties.length,
    durationMs,
    propertyReports
  };
}
