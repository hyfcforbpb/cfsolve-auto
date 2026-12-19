#!/usr/bin/env node
/**
 * discover.cjs — structural (AST-based) discovery of the BuyTea VM dispatch
 * structure, independent of obfuscated identifier names.
 *
 * The previous string-anchor instrumentation (state-instrument.cjs) matched exact
 * source text like `function pV(f5,f9,fP,fu,fQ){` and `(0,IY[f5[1]])(f8)`. That
 * breaks on any runner variant that renames functions/registers (the live
 * differential failed with `anchor pV-args expected 1 found 0`). This module
 * instead discovers the same structures from the AST:
 *
 *   - handler table: a large ArrayExpression assignment that is the object of a
 *     detached-sequence computed call whose index is a *register/variable* (a
 *     MemberExpression or an Identifier), which distinguishes it from the
 *     obfuscator's *string-constant* table (whose indices are Literal /
 *     BinaryExpression constants).
 *   - dispatch functions (pR/pi): the functions that contain such a dispatch on
 *     the handler table. The two forms are distinguished by the sequence prefix:
 *       pR -> prefix is the numeric literal 0        `(0, TABLE[reg])(m)`
 *       pi -> prefix is a non-literal (Identifier or MemberExpression)
 *                                                  `(loc, TABLE[reg])(m)`
 *     The index expression shape (computed member `f5[0]` vs bare identifier
 *     `FZ`) is NOT required to be uniform across variants.
 *   - caller (gbb): the function that invokes the dispatch functions, guarded by
 *     a `program.length === 0` check (empty program -> pi, else -> pR). The pR
 *     dispatch may be INLINED in this caller (a single unified state machine),
 *     so the caller and the pR dispatcher are allowed to be the same function.
 *   - entry (pV): the function containing `new <MachineClass>(...)` and a
 *     reference to the caller (gbb) — whether a direct call, an arrow
 *     continuation, or a wrapper argument (the entry never names the caller
 *     directly; it goes through the Q()/e() wrapper).
 *
 * All discovery is by structure, so renamed identifiers are handled. When a
 * required structure is absent or ambiguous, discovery throws a bounded
 * `unsupported_anchor` error that names the missing structure and a numeric
 * candidate count — never raw source text.
 */

'use strict';

const acorn = require('acorn');

const HANDLER_TABLE_MIN = 200; // handler table has 256 entries; allow some slack
const HANDLER_TABLE_MAX = 256;

class UnsupportedAnchor extends Error {
  constructor(structure, detail) {
    // detail is a small, non-source object (counts / kinds), never source text.
    super(`unsupported_anchor: ${structure}`);
    this.name = 'UnsupportedAnchor';
    this.code = 'unsupported_anchor';
    this.structure = structure;
    this.detail = detail || {};
  }
}

// ---------------------------------------------------------------------------
// AST walking helpers
// ---------------------------------------------------------------------------

const SKIP_KEYS = new Set(['start', 'end', 'type', 'loc', 'range']);

function walk(node, visit, state) {
  if (!node || typeof node.type !== 'string') return state;
  state = visit(node, state) || state;
  for (const key of Object.keys(node)) {
    if (SKIP_KEYS.has(key)) continue;
    const value = node[key];
    if (Array.isArray(value)) {
      for (const child of value) {
        if (child && typeof child.type === 'string') walk(child, visit, state);
      }
    } else if (value && typeof value.type === 'string') {
      walk(value, visit, state);
    }
  }
  return state;
}

function isIdentifier(node, name) {
  return node && node.type === 'Identifier' && (name === undefined || node.name === name);
}

function isNumericLiteral(node, value) {
  return (
    node &&
    node.type === 'Literal' &&
    typeof node.value === 'number' &&
    (value === undefined || node.value === value)
  );
}

// Is `node` a computed member read like `reg[0]` / `reg[1]` (a register read)?
function isRegisterRead(node) {
  return node && node.type === 'MemberExpression' && node.computed;
}

// Is `node` a register/variable index (MemberExpression or Identifier)? This
// distinguishes a VM *handler* table (runtime opcode index) from the obfuscator's
// *string-constant* table (Literal / BinaryExpression constant index).
function isVariableIndex(node) {
  return node && (node.type === 'MemberExpression' || node.type === 'Identifier');
}

// A detached-sequence computed table call: `(prefix..., TABLE[index])(args)`
// where the last sequence element is a computed MemberExpression. Returns a
// descriptor or null.
function matchDetachedTableCall(node) {
  if (!node || node.type !== 'CallExpression') return null;
  if (node.callee.type !== 'SequenceExpression') return null;
  const exprs = node.callee.expressions;
  if (exprs.length < 2) return null;
  const last = exprs[exprs.length - 1];
  if (!last || last.type !== 'MemberExpression' || !last.computed) return null;
  if (!isIdentifier(last.object)) return null; // table must be a bare identifier
  return {
    node,
    tableName: last.object.name,
    tableObject: last.object,
    indexNode: last.property,
    indexIsRegister: isRegisterRead(last.property),
    prefixNodes: exprs.slice(0, -1),
    member: last,
  };
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

function parseScript(source) {
  return acorn.parse(source, {
    ecmaVersion: 'latest',
    sourceType: 'script',
    allowHashBang: true,
  });
}

// Collect candidate handler tables: large array assignments (var x = [...] or
// x = [...]) with element count in [HANDLER_TABLE_MIN, HANDLER_TABLE_MAX].
function findArrayTables(ast) {
  const tables = [];
  walk(ast, (node) => {
    if (
      node.type === 'VariableDeclarator' &&
      isIdentifier(node.id) &&
      node.init &&
      node.init.type === 'ArrayExpression'
    ) {
      const n = node.init.elements.length;
      if (n >= HANDLER_TABLE_MIN && n <= HANDLER_TABLE_MAX) {
        tables.push({ name: node.id.name, node: node.init, elements: n, kind: 'var' });
      }
    }
    if (
      node.type === 'AssignmentExpression' &&
      node.operator === '=' &&
      isIdentifier(node.left) &&
      node.right.type === 'ArrayExpression'
    ) {
      const n = node.right.elements.length;
      if (n >= HANDLER_TABLE_MIN && n <= HANDLER_TABLE_MAX) {
        tables.push({ name: node.left.name, node: node.right, elements: n, kind: 'assign' });
      }
    }
  });
  return tables;
}

// Collect all detached-sequence computed table calls in the tree, each tagged
// with the enclosing function declaration (if any).
function findDispatchCalls(ast) {
  const calls = [];
  function recurse(node, fnStack) {
    if (!node || typeof node.type !== 'string') return;
    if ((node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression') && node.id) {
      fnStack = fnStack.concat([{ name: node.id.name, node }]);
    } else if (node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression') {
      fnStack = fnStack.concat([{ name: null, node }]);
    }
    const match = matchDetachedTableCall(node);
    if (match) {
      const enclosing = fnStack.length ? fnStack[fnStack.length - 1] : null;
      calls.push({ ...match, enclosingFunction: enclosing });
    }
    for (const key of Object.keys(node)) {
      if (SKIP_KEYS.has(key)) continue;
      const value = node[key];
      if (Array.isArray(value)) {
        for (const child of value) if (child && typeof child.type === 'string') recurse(child, fnStack);
      } else if (value && typeof value.type === 'string') {
        recurse(value, fnStack);
      }
    }
  }
  recurse(ast, []);
  return calls;
}

// Discover the handler table + the two dispatch call sites and their enclosing
// functions. The pR dispatcher and the gbb caller MAY be the same function
// (inline-pR), so we return the enclosing function of each dispatch call and let
// discoverCaller reconcile them.
function discoverDispatch(ast) {
  const tables = findArrayTables(ast);
  const tableNames = new Set(tables.map((t) => t.name));
  const calls = findDispatchCalls(ast);

  // Step 1: identify the handler table via a detached call with a register/
  // variable index (MemberExpression or Identifier), distinguishing it from the
  // constant-indexed string table.
  const handlerMarkers = calls.filter(
    (c) => tableNames.has(c.tableName) && isVariableIndex(c.indexNode),
  );

  if (handlerMarkers.length === 0) {
    throw new UnsupportedAnchor('handler_table_dispatch', {
      arrayTables: tables.length,
      detachedCalls: calls.length,
      variableIndexedOnTable: 0,
    });
  }

  const handlerTableNames = [...new Set(handlerMarkers.map((c) => c.tableName))];
  if (handlerTableNames.length !== 1) {
    throw new UnsupportedAnchor('handler_table', {
      candidateTables: handlerTableNames.length,
    });
  }
  const tableName = handlerTableNames[0];
  const table = tables.find((t) => t.name === tableName);

  // Step 2: collect every detached call on the handler table and split by prefix.
  const onHandler = calls.filter((c) => c.tableName === tableName);
  const pRForm = [];
  const piForm = [];
  for (const c of onHandler) {
    if (c.prefixNodes.length !== 1) continue;
    const prefix = c.prefixNodes[0];
    if (isNumericLiteral(prefix, 0)) {
      pRForm.push(c);
    } else if (prefix.type === 'Identifier' || prefix.type === 'MemberExpression') {
      // non-literal prefix that evaluates to 0 at runtime (f7 / FO[0] / ...)
      piForm.push(c);
    }
  }

  if (pRForm.length === 0 || piForm.length === 0) {
    throw new UnsupportedAnchor('dispatch_forms', {
      table: tableName,
      pRForm: pRForm.length,
      piForm: piForm.length,
    });
  }

  // Each form must resolve to a single enclosing dispatch function.
  function singleFunction(calls, label) {
    const fns = [...new Set(calls.map((c) => c.enclosingFunction && c.enclosingFunction.name))];
    if (fns.length !== 1 || !fns[0]) {
      throw new UnsupportedAnchor(`dispatch_function_${label}`, {
        functions: fns.length,
        named: fns.filter(Boolean).length,
      });
    }
    return { name: fns[0], node: calls[0].enclosingFunction.node, call: calls[0] };
  }

  const pR = singleFunction(pRForm, 'pR');
  const pi = singleFunction(piForm, 'pi');

  return {
    table: { name: tableName, node: table.node, elements: table.elements, kind: table.kind },
    pR, // { name, node, call } — node may === caller.node (inline-pR)
    pi,
    pRIndexNode: pR.call.indexNode,
    piIndexNode: pi.call.indexNode,
    pRMachineArg: pR.call.node.arguments[0] || null,
    piMachineArg: pi.call.node.arguments[0] || null,
  };
}

// Discover the caller (gbb): a function that invokes the dispatch functions and
// selects between them with a `program.length === 0` guard (empty program -> pi,
// else -> pR). The guard may be written `.length === 0` or in the obfuscated
// computed form `program[lengthVar] === zeroVar`. To avoid matching a *different*
// same-named function (the decoded script contains duplicate `pR`/`pi`
// declarations), the caller's direct `pi(...)` call must have an argument count
// equal to the dispatch `pi` function's parameter count.
//
// INLINE-pR: the caller may be the SAME function as the pR dispatcher (a unified
// state machine that contains both the `(0,TABLE[...])` pR dispatch and the
// `pi(...)` call + length guard). We therefore do NOT exclude the pR dispatcher
// from being the caller; we only require the pi-call + arity + pR reference.
function discoverCaller(ast, dispatch) {
  const pRName = dispatch.pR.name;
  const piName = dispatch.pi.name;
  const piArity = dispatch.pi.node.params ? dispatch.pi.node.params.length : null;

  const fnNodes = [];
  walk(ast, (node) => {
    if (node.type === 'FunctionDeclaration' && node.id) fnNodes.push(node);
  });

  const candidates = [];
  for (const fn of fnNodes) {
    let refsPR = false;
    let piCallArity = null;
    let hasLengthZero = false;
    walk(fn.body, (n) => {
      // pR is passed through a wrapper (Q(..., pR, ...)) OR inlined (the function
      // IS the pR dispatcher). Count a bare reference to the pR name; if the pR
      // dispatcher is this function itself, that also counts.
      if (isIdentifier(n, pRName)) refsPR = true;
      // direct pi(...) call — record its arity
      if (n.type === 'CallExpression' && isIdentifier(n.callee, piName)) {
        piCallArity = n.arguments.length;
      }
      // length guard, both `.length === 0` and computed `x[len] === 0` forms
      if (
        n.type === 'BinaryExpression' &&
        (n.operator === '===' || n.operator === '==') &&
        ((n.right.type === 'Literal' && n.right.value === 0) ||
          (n.left.type === 'Literal' && n.left.value === 0) ||
          n.right.type === 'Identifier' ||
          n.left.type === 'Identifier')
      ) {
        const member =
          n.left.type === 'MemberExpression' ? n.left :
          n.right.type === 'MemberExpression' ? n.right : null;
        if (member) {
          if (!member.computed && member.property.name === 'length') hasLengthZero = true;
          // computed form: obj[lenVar] compared against a zero/identifier
          if (member.computed) hasLengthZero = true;
        }
      }
    });
    // If this function IS the pR dispatcher, it inherently "references" pR.
    const isPRDispatcher = fn.id.name === pRName;
    const arityMatches = piArity === null || piCallArity === null || piCallArity === piArity;
    if ((refsPR || isPRDispatcher) && piCallArity !== null && arityMatches) {
      candidates.push({ name: fn.id.name, node: fn, hasLengthZero, piCallArity, isPRDispatcher });
    }
  }

  if (candidates.length === 0) {
    throw new UnsupportedAnchor('caller', { pRName, piName, piArity, candidates: 0 });
  }
  // Prefer candidates that have the length guard. If exactly one guarded
  // candidate remains, it is the caller. If the guard does not disambiguate
  // (zero or more than one guarded candidate, or more than one unguarded
  // candidate when none are guarded), the caller is AMBIGUOUS and we must fail
  // closed with a bounded unsupported_anchor — never silently pick the first.
  const withGuard = candidates.filter((c) => c.hasLengthZero);
  let chosen;
  if (withGuard.length === 1) {
    chosen = withGuard[0];
  } else if (withGuard.length === 0 && candidates.length === 1) {
    chosen = candidates[0];
  } else {
    throw new UnsupportedAnchor('caller_ambiguous', {
      pRName,
      piName,
      candidates: candidates.length,
      guarded: withGuard.length,
    });
  }
  return {
    name: chosen.name,
    node: chosen.node,
    hasLengthZero: chosen.hasLengthZero,
    candidateCount: candidates.length,
    guardedCount: withGuard.length,
    // true when the caller is also the pR dispatcher (inline-pR unified machine)
    inlinePR: chosen.node === dispatch.pR.node,
  };
}

// Build a declaration-identity map for the whole AST: for each top-level
// function/class/variable name, how many times it is declared and as what. A
// name is UNIQUELY RESOLVABLE only when it is declared exactly once as a
// FunctionDeclaration or ClassDeclaration. Names declared more than once (the
// decoded script has duplicate `pR`/`pi` declarations) or as variables are
// treated as SHADOWED/AMBIGUOUS and are rejected from the reference closure, so
// the closure follows declaration identity rather than bare identifier names.
function buildDeclarationMap(ast) {
  const decls = new Map(); // name -> { functions: n, classes: n, variables: n }
  const bump = (name, kind) => {
    if (!decls.has(name)) decls.set(name, { functions: 0, classes: 0, variables: 0 });
    decls.get(name)[kind] += 1;
  };
  walk(ast, (n) => {
    if (n.type === 'FunctionDeclaration' && n.id) bump(n.id.name, 'functions');
    else if (n.type === 'ClassDeclaration' && n.id) bump(n.id.name, 'classes');
    else if (n.type === 'VariableDeclarator' && n.id && n.id.type === 'Identifier') {
      bump(n.id.name, 'variables');
    }
  });
  return decls;
}

// A name resolves to a single callable declaration iff it is declared exactly
// once as a function or class. Duplicate function/class declarations (the
// decoded script has `pR`/`pi` declared twice) are AMBIGUOUS and rejected. A
// single class that is ALSO assigned to a variable (e.g. `var pN = class pN{}`)
// is NOT shadowing — the class declaration remains authoritative for `new`, so
// variable declarations do not disqualify a name here.
function uniquelyResolvable(decls, name) {
  const d = decls.get(name);
  if (!d) return false;
  const callable = d.functions + d.classes;
  return callable === 1;
}

// Discover the entry (pV): a function containing `new <Class>(...)` and a
// reference to the caller (gbb). The entry never names the caller directly — it
// invokes it through a wrapper (H2 -> gP -> K_ in the live variant), an arrow
// continuation, or a Q()/e() argument. We accept a reference to the caller OR to
// any function that (transitively, up to a small depth) references the caller,
// but ONLY through uniquely-resolvable declaration identities (shadowed or
// duplicate names are rejected). The machine class is the NewExpression callee
// and must be a uniquely-resolvable ClassDeclaration.
function discoverEntry(ast, caller) {
  const callerName = caller.name;
  const decls = buildDeclarationMap(ast);

  // The caller itself must be uniquely resolvable, otherwise the reference
  // closure cannot be trusted to follow declaration identity.
  if (!uniquelyResolvable(decls, callerName)) {
    throw new UnsupportedAnchor('entry_scope', { callerName, reason: 'caller_not_unique' });
  }

  const fnNodes = [];
  walk(ast, (node) => {
    if (node.type === 'FunctionDeclaration' && node.id) fnNodes.push(node);
  });

  // Map each function name -> set of uniquely-resolvable function/class names it
  // references. Shadowed/duplicate names are excluded from the reference set.
  const refsOf = new Map();
  for (const fn of fnNodes) {
    const refs = new Set();
    walk(fn.body, (n) => {
      if (n.type === 'Identifier' && uniquelyResolvable(decls, n.name)) refs.add(n.name);
    });
    refsOf.set(fn.id.name, refs);
  }

  // Compute the set of functions that can reach the caller within `maxDepth`
  // wrapper hops (including the caller itself), following only uniquely
  // resolvable references.
  const maxDepth = 3;
  let reachable = new Set([callerName]);
  for (let d = 0; d < maxDepth; d++) {
    const next = new Set(reachable);
    for (const [name, refs] of refsOf) {
      for (const r of refs) {
        if (reachable.has(r)) next.add(name);
      }
    }
    reachable = next;
  }

  const candidates = [];
  for (const fn of fnNodes) {
    let machineClass = null;
    let newNode = null;
    walk(fn.body, (n) => {
      if (
        n.type === 'NewExpression' &&
        isIdentifier(n.callee) &&
        decls.get(n.callee.name) &&
        decls.get(n.callee.name).classes === 1
      ) {
        if (!machineClass) {
          machineClass = n.callee.name;
          newNode = n;
        }
      }
    });
    if (!machineClass) continue;
    // does this function reference any function that can reach the caller?
    const refs = refsOf.get(fn.id.name) || new Set();
    let reachesCaller = false;
    for (const r of refs) {
      if (reachable.has(r)) {
        reachesCaller = true;
        break;
      }
    }
    if (reachesCaller) {
      candidates.push({ name: fn.id.name, node: fn, machineClass, newNode });
    }
  }

  if (candidates.length === 0) {
    throw new UnsupportedAnchor('entry', { callerName, candidates: 0 });
  }
  if (candidates.length > 1) {
    // Ambiguous entry; report count, not source.
    throw new UnsupportedAnchor('entry', { callerName, candidates: candidates.length });
  }
  const c = candidates[0];
  return { name: c.name, node: c.node, machineClass: c.machineClass, newNode: c.newNode };
}

// Full discovery pipeline.
function discover(source) {
  const ast = parseScript(source);
  const dispatch = discoverDispatch(ast);
  const caller = discoverCaller(ast, dispatch);
  const entry = discoverEntry(ast, caller);
  return { ast, dispatch, caller, entry };
}

module.exports = {
  discover,
  discoverDispatch,
  discoverCaller,
  discoverEntry,
  parseScript,
  UnsupportedAnchor,
  // exported for tests
  matchDetachedTableCall,
  findArrayTables,
  findDispatchCalls,
  isVariableIndex,
};
