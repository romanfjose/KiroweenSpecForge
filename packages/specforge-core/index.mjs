// packages/specforge-core/index.mjs
// Unified Zero-Dependency Skeleton Crew Exports for SpecForge

export {
  parseEarsRequirements,
  evaluateInlineEarsClauses,
  fuzzInlineEarsClauses,
  parseCorrectnessProperties,
  parseSpecTasks,
  compileSpecDir,
  validateAdapterAgainstSpecIr,
  compileWorkspaceSpecs
} from './src/ears-compiler.mjs';

export {
  parseFormalPredicateAst,
  compileEarsClauseToAst,
  evaluateAstNode,
  evaluateCompiledClause
} from './src/ears-ast-engine.mjs';

export {
  createMulberry32,
  measureInputComplexity,
  shrinkCounterexample,
  runPropertyFuzzer
} from './src/pbt-fuzzer.mjs';

export {
  CANARY_HONEYPOT_ENV,
  executeInCanarySandbox,
  evaluateCustomPayloadSideBySide,
  runDriftRace
} from './src/sandbox-race.mjs';

export {
  deriveDeterministicEd25519KeyPair,
  getTrustedPublicKeySpkiHex,
  canonicalizeJson,
  signAttestationReceipt,
  verifyAttestationReceipt
} from './src/attestation.mjs';

export {
  parseKiroWorkflowYaml,
  executeKiroWorkflowFile
} from './src/workflow-runner.mjs';
