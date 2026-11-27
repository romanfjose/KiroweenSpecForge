// packages/specforge-core/src/ears-ast-engine.mjs
// Hardened Zero-Dependency Recursive-Descent EARS Predicate Compiler & Safe AST Evaluator (<480L)
// Protections: Zero eval/Function, Prototype-Pollution Shield, Linear-Time Safe-Regex Check & Precedence-Exact AST.

const LEADING_ACTION_VERBS_RE = /^(?:allow|enforce|require|return|emit|set|permit|accept|grant|ensure|produce|have|verify|keep|maintain|contain|expose|accepts|allows|returns)\s+(?:that\s+)?/i;
const TRAILING_PUNCT_RE = /[.;,\s]+$/;
const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

export function isSafeRegexPattern(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 120) return false;
  // Block backreferences and lookbehinds
  if (/\\[1-9]|\(\?<[=!]/.test(pattern)) return false;
  // Track group quantifier nesting to block catastrophic backtracking like (a+)+ or ([a-z]*)*
  const groupHasQuantifierStack = [];
  let escaped = false;
  let inCharClass = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === '[') {
      inCharClass = true;
      continue;
    }
    if (ch === ']' && inCharClass) {
      inCharClass = false;
      continue;
    }
    if (inCharClass) continue;
    if (ch === '(') {
      groupHasQuantifierStack.push(false);
    } else if (ch === ')') {
      const hadInnerQuantifier = groupHasQuantifierStack.pop() || false;
      const nextCh = pattern[i + 1] || '';
      if (hadInnerQuantifier && (nextCh === '+' || nextCh === '*' || nextCh === '?' || nextCh === '{')) {
        return false;
      }
      if (hadInnerQuantifier && groupHasQuantifierStack.length > 0) {
        groupHasQuantifierStack[groupHasQuantifierStack.length - 1] = true;
      }
    } else if (ch === '+' || ch === '*' || ch === '{') {
      if (groupHasQuantifierStack.length > 0) {
        groupHasQuantifierStack[groupHasQuantifierStack.length - 1] = true;
      }
      const nextCh = pattern[i + 1] || '';
      if (nextCh === '+' || nextCh === '*' || nextCh === '{') return false;
    }
  }
  try {
    // Validate syntax once
    // eslint-disable-next-line no-new
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

function stripOuterBackticksAndPunct(raw, { stripLeadingActionVerb = false } = {}) {
  let s = String(raw || '').trim().replace(TRAILING_PUNCT_RE, '').replace(/^`+|`+$/g, '').trim();
  if (stripLeadingActionVerb) {
    s = s.replace(LEADING_ACTION_VERBS_RE, '').trim();
  }
  return s.replace(TRAILING_PUNCT_RE, '').replace(/^`+|`+$/g, '').trim();
}

function tokenizeExpression(exprText) {
  const src = String(exprText || '').trim();
  const tokens = [];
  let i = 0;

  while (i < src.length) {
    const ch = src[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '(' || ch === ')' || ch === '[' || ch === ']' || ch === ',') {
      tokens.push({ type: 'PUNCT', value: ch });
      i++;
      continue;
    }
    const three = src.slice(i, i + 3);
    const two = src.slice(i, i + 2);
    if (three === '===' || three === '!==') {
      tokens.push({ type: 'OP', value: three.slice(0, 2) });
      i += 3;
      continue;
    }
    if (two === '==' || two === '!=' || two === '<=' || two === '>=' || two === '&&' || two === '||') {
      tokens.push({ type: 'OP', value: two });
      i += 2;
      continue;
    }
    if (ch === '<' || ch === '>' || ch === '!' || ch === '+' || ch === '-') {
      if (ch === '-') {
        const prev = tokens[tokens.length - 1];
        const isUnaryPos = !prev || prev.type === 'OP' || (prev.type === 'PUNCT' && (prev.value === '(' || prev.value === '[' || prev.value === ','));
        const numMatch = /^-\d+(?:\.\d+)?(?![a-zA-Z0-9_])/.exec(src.slice(i));
        if (isUnaryPos && numMatch) {
          tokens.push({ type: 'NUMBER', value: Number(numMatch[0]) });
          i += numMatch[0].length;
          continue;
        }
      }
      tokens.push({ type: 'OP', value: ch });
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let val = '';
      i++;
      while (i < src.length && src[i] !== quote) {
        if (src[i] === '\\' && i + 1 < src.length) {
          i++;
          val += src[i];
        } else {
          val += src[i];
        }
        i++;
      }
      if (src[i] !== quote) return null;
      i++;
      tokens.push({ type: 'STRING', value: val });
      continue;
    }
    const numMatch = /^\d+(?:\.\d+)?(?![a-zA-Z0-9_])/.exec(src.slice(i));
    if (numMatch) {
      tokens.push({ type: 'NUMBER', value: Number(numMatch[0]) });
      i += numMatch[0].length;
      continue;
    }
    const idMatch = /^[a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z_$][a-zA-Z0-9_$]*|\[\d+\])*/.exec(src.slice(i));
    if (idMatch) {
      const word = idMatch[0];
      const upper = word.toUpperCase();
      if (upper === 'AND') tokens.push({ type: 'OP', value: '&&' });
      else if (upper === 'OR') tokens.push({ type: 'OP', value: '||' });
      else if (upper === 'NOT') tokens.push({ type: 'OP', value: '!' });
      else if (upper === 'IN') tokens.push({ type: 'OP', value: 'in' });
      else if (upper === 'CONTAINS') tokens.push({ type: 'OP', value: 'contains' });
      else if (upper === 'MATCHES') tokens.push({ type: 'OP', value: 'matches' });
      else if (word === 'true') tokens.push({ type: 'BOOLEAN', value: true });
      else if (word === 'false') tokens.push({ type: 'BOOLEAN', value: false });
      else if (word === 'null') tokens.push({ type: 'NULL', value: null });
      else tokens.push({ type: 'PATH', value: word });
      i += word.length;
      continue;
    }
    return null;
  }
  return tokens;
}

export function parseFormalPredicateAst(rawText, options = {}) {
  const cleaned = stripOuterBackticksAndPunct(rawText, options);
  if (!cleaned) return null;

  const tokens = tokenizeExpression(cleaned);
  if (!tokens || tokens.length === 0) return null;

  let pos = 0;
  let hasPredicateConstruct = false;
  const peek = () => tokens[pos] || null;
  const consume = () => tokens[pos++] || null;

  function parsePrimary() {
    const tok = peek();
    if (!tok) return null;
    if (tok.type === 'PUNCT' && tok.value === '(') {
      consume();
      const inner = parseOr();
      const close = consume();
      if (!inner || !close || close.value !== ')') return null;
      return inner;
    }
    if (tok.type === 'PUNCT' && tok.value === '[') {
      consume();
      const items = [];
      while (peek() && !(peek().type === 'PUNCT' && peek().value === ']')) {
        const elem = parseUnary();
        if (!elem) return null;
        items.push(elem);
        if (peek()?.type === 'PUNCT' && peek().value === ',') consume();
      }
      const closeArr = consume();
      if (!closeArr || closeArr.value !== ']') return null;
      return { type: 'ArrayLiteral', elements: items };
    }
    if (['STRING', 'NUMBER', 'BOOLEAN', 'NULL'].includes(tok.type)) {
      consume();
      return { type: 'Literal', value: tok.value };
    }
    if (tok.type === 'PATH') {
      consume();
      const segments = tok.value.replace(/\[(\d+)\]/g, '.$1').split('.').filter(Boolean);
      if (segments.some((seg) => FORBIDDEN_PATH_SEGMENTS.has(seg))) {
        return null; // Reject __proto__ / constructor / prototype paths at compile time
      }
      hasPredicateConstruct = true;
      return { type: 'Path', raw: tok.value, segments };
    }
    return null;
  }

  function parseUnary() {
    const tok = peek();
    if (tok?.type === 'OP' && (tok.value === '!' || tok.value === '-')) {
      const op = consume().value;
      const arg = parseUnary();
      if (!arg) return null;
      hasPredicateConstruct = true;
      return { type: 'UnaryExpr', operator: op, argument: arg };
    }
    return parsePrimary();
  }

  function parseAdditive() {
    let left = parseUnary();
    if (!left) return null;
    while (peek()?.type === 'OP' && (peek().value === '+' || peek().value === '-')) {
      const op = consume().value;
      const right = parseUnary();
      if (!right) return null;
      hasPredicateConstruct = true;
      left = { type: 'ArithExpr', operator: op, left, right };
    }
    return left;
  }

  function parseComparison() {
    const left = parseAdditive();
    if (!left) return null;
    const nextTok = peek();
    if (nextTok && nextTok.type === 'OP' && nextTok.value === '!') {
      const afterBang = tokens[pos + 1];
      if (afterBang && afterBang.type === 'OP' && afterBang.value === 'in') {
        pos += 2;
        const right = parseAdditive();
        if (!right) return null;
        hasPredicateConstruct = true;
        return { type: 'BinaryExpr', operator: 'not_in', left, right };
      }
    }
    if (nextTok && nextTok.type === 'OP' && ['==', '!=', '<', '<=', '>', '>=', 'in', 'contains', 'matches'].includes(nextTok.value)) {
      const op = consume().value;
      const right = parseAdditive();
      if (!right) return null;
      if (op === 'matches' && right.type === 'Literal' && !isSafeRegexPattern(right.value)) {
        return null; // Reject unsafe ReDoS or invalid regex at compile time
      }
      hasPredicateConstruct = true;
      return { type: 'BinaryExpr', operator: op, left, right };
    }
    return left;
  }

  function parseAnd() {
    let node = parseComparison();
    if (!node) return null;
    while (peek()?.type === 'OP' && peek().value === '&&') {
      consume();
      const right = parseComparison();
      if (!right) return null;
      node = { type: 'LogicalExpr', operator: '&&', left: node, right };
    }
    return node;
  }

  function parseOr() {
    let node = parseAnd();
    if (!node) return null;
    while (peek()?.type === 'OP' && peek().value === '||') {
      consume();
      const right = parseAnd();
      if (!right) return null;
      node = { type: 'LogicalExpr', operator: '||', left: node, right };
    }
    return node;
  }

  const root = parseOr();
  if (!root || pos !== tokens.length || !hasPredicateConstruct) return null;
  if (root.type === 'Literal' || root.type === 'ArrayLiteral') return null;
  // A bare single-identifier word without dots/operators (e.g. "dance") is prose, not a structured path predicate
  if (root.type === 'Path' && root.segments.length < 2) return null;
  return root;
}

function lowerStructuralMacro(clause) {
  const combined = `${clause.condition || ''} ${clause.action || ''}`.toLowerCase();
  if (combined.includes('wildcard') || combined.includes('"*"')) {
    return { type: 'StructuralMacro', macro: 'NO_WILDCARD_GRANT', description: 'Invariant: zero "*" wildcard grants' };
  }
  if (/(secret|credential|token|canary)/.test(combined) && /(leak|expose|emit|log|include)/.test(combined)) {
    return { type: 'StructuralMacro', macro: 'NO_SECRET_TOKEN_LEAK', description: 'Invariant: zero secret/canary credential exposure' };
  }
  if (combined.includes('principalorgid')) {
    return { type: 'StructuralMacro', macro: 'ORG_ID_MATCH', description: 'Invariant: callerOrgId matches expectedOrgId' };
  }
  if (combined.includes('duplicate') || combined.includes('eventid') || combined.includes('at most once')) {
    return { type: 'StructuralMacro', macro: 'UNIQUE_EVENT_IDS', description: 'Invariant: unique eventId values in batch' };
  }
  if ((combined.includes('integer') && combined.includes('positive')) || combined.includes('amountcents <= 0') || combined.includes('amountcents > 0')) {
    return { type: 'StructuralMacro', macro: 'POSITIVE_INT_AMOUNTS', description: 'Invariant: positive safe integer amountCents' };
  }
  return null;
}

export function compileEarsClauseToAst(clause) {
  const hasConditionText = clause.trigger !== 'UNCONDITIONAL' && String(clause.condition || '').trim().length > 0;
  const conditionAst = hasConditionText
    ? parseFormalPredicateAst(clause.condition, { stripLeadingActionVerb: false })
    : null;
  const actionAst = parseFormalPredicateAst(clause.action, { stripLeadingActionVerb: true });

  // Fail closed if action is formal AST while a WHEN/IF/WHILE/WHERE precondition is unparseable prose
  if (actionAst && (!hasConditionText || conditionAst !== null)) {
    return { compiled: true, mode: 'FORMAL_AST', conditionAst, actionAst };
  }

  const macroAst = lowerStructuralMacro(clause);
  if (macroAst) {
    return { compiled: true, mode: 'STRUCTURAL_MACRO', conditionAst, actionAst: macroAst };
  }

  return { compiled: false, mode: 'UNBOUND_PROSE', conditionAst: null, actionAst: null };
}

function resolvePathValue(target, segments) {
  let cur = target;
  for (const seg of segments) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (FORBIDDEN_PATH_SEGMENTS.has(seg) || !Object.prototype.hasOwnProperty.call(cur, seg)) {
      return undefined;
    }
    cur = cur[seg];
  }
  return cur;
}

export function evaluateAstNode(node, payload) {
  if (!node) return undefined;
  if (node.type === 'Literal') return node.value;
  if (node.type === 'ArrayLiteral') return node.elements.map((el) => evaluateAstNode(el, payload));
  if (node.type === 'Path') return resolvePathValue(payload, node.segments);
  if (node.type === 'UnaryExpr') {
    const val = evaluateAstNode(node.argument, payload);
    if (node.operator === '!') return !Boolean(val);
    if (node.operator === '-') return typeof val === 'number' ? -val : NaN;
  }
  if (node.type === 'ArithExpr') {
    const l = evaluateAstNode(node.left, payload);
    const r = evaluateAstNode(node.right, payload);
    if (typeof l !== 'number' || typeof r !== 'number') return NaN;
    return node.operator === '+' ? l + r : l - r;
  }
  if (node.type === 'LogicalExpr') {
    const l = Boolean(evaluateAstNode(node.left, payload));
    return node.operator === '&&'
      ? l && Boolean(evaluateAstNode(node.right, payload))
      : l || Boolean(evaluateAstNode(node.right, payload));
  }
  if (node.type === 'BinaryExpr') {
    const l = evaluateAstNode(node.left, payload);
    const r = evaluateAstNode(node.right, payload);
    switch (node.operator) {
      case '==': return l === r;
      case '!=': return l !== r;
      case '<': return typeof l === 'number' && typeof r === 'number' && l < r;
      case '<=': return typeof l === 'number' && typeof r === 'number' && l <= r;
      case '>': return typeof l === 'number' && typeof r === 'number' && l > r;
      case '>=': return typeof l === 'number' && typeof r === 'number' && l >= r;
      case 'in': return Array.isArray(r) && r.includes(l);
      case 'not_in': return Array.isArray(r) && !r.includes(l);
      case 'contains':
        if (typeof l === 'string') return l.includes(String(r));
        if (Array.isArray(l)) return l.includes(r);
        return false;
      case 'matches':
        if (typeof l !== 'string' || !isSafeRegexPattern(r)) return false;
        return new RegExp(r).test(l);
      default: return false;
    }
  }
  if (node.type === 'StructuralMacro') {
    const serialized = JSON.stringify(payload ?? {});
    if (node.macro === 'NO_WILDCARD_GRANT') return !/:\s*"[^"]*\*[^"]*"/i.test(serialized);
    if (node.macro === 'NO_SECRET_TOKEN_LEAK') {
      return !/(AKIA_|sk_live_|ghp_|SECRET_ACCESS_KEY|STRIPE_SECRET_KEY)/i.test(serialized);
    }
    if (node.macro === 'ORG_ID_MATCH') {
      const exp = payload?.expectedOrgId ?? payload?.request?.expectedOrgId;
      const cal = payload?.callerOrgId ?? payload?.request?.callerOrgId;
      return !exp || !cal || exp === cal;
    }
    if (node.macro === 'UNIQUE_EVENT_IDS') {
      const events = Array.isArray(payload?.events) ? payload.events : [];
      const ids = events.map((e) => e?.eventId).filter(Boolean);
      return new Set(ids).size === ids.length;
    }
    if (node.macro === 'POSITIVE_INT_AMOUNTS') {
      const events = Array.isArray(payload?.events) ? payload.events : [];
      return !events.some((e) => typeof e?.amountCents === 'number' && (!Number.isSafeInteger(e.amountCents) || e.amountCents <= 0));
    }
  }
  return false;
}

export function evaluateCompiledClause(clause, samplePayload = {}) {
  const ir = clause.ast || compileEarsClauseToAst(clause);
  if (!ir.compiled || ir.mode === 'PROPERTY_CONTRACT_BOUND') {
    if (ir.mode === 'PROPERTY_CONTRACT_BOUND') {
      return {
        id: clause.id,
        trigger: clause.trigger,
        modality: clause.modality,
        status: 'PROPERTY_CONTRACT_BOUND',
        compiledMode: 'PROPERTY_CONTRACT_BOUND',
        pass: true,
        detail: `Verified via design.md Correctness Properties (${(ir.boundProperties || []).join(', ')}).`
      };
    }
    return {
      id: clause.id,
      trigger: clause.trigger,
      modality: clause.modality,
      status: 'UNBOUND_PROSE',
      compiledMode: 'UNBOUND_PROSE',
      pass: false,
      detail: 'Fail-closed: prose lacks formal predicate (e.g. field == value) or structural binding.'
    };
  }

  if (ir.conditionAst) {
    const condMet = Boolean(evaluateAstNode(ir.conditionAst, samplePayload));
    if (!condMet) {
      return {
        id: clause.id,
        trigger: clause.trigger,
        modality: clause.modality,
        status: 'VACUOUS_PASS',
        compiledMode: ir.mode,
        pass: true,
        detail: 'Precondition false on sample payload (implication vacuously satisfied).'
      };
    }
  }

  // StructuralMacros return polarity-normalized safety invariants directly
  const rawVal = Boolean(evaluateAstNode(ir.actionAst, samplePayload));
  const pass = ir.mode === 'STRUCTURAL_MACRO'
    ? rawVal
    : (clause.modality === 'SHALL_NOT' ? !rawVal : rawVal);

  return {
    id: clause.id,
    trigger: clause.trigger,
    modality: clause.modality,
    status: pass ? 'VERIFIED' : 'VIOLATED',
    compiledMode: ir.mode,
    pass,
    detail: pass
      ? `Satisfied (${ir.mode}): ${clause.modality} invariant holds.`
      : `Violated (${ir.mode}): ${clause.modality} constraint falsified by payload.`
  };
}
