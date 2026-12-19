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
 *     detached-sequence computed call whose index is a *register read* (a
 *     computed MemberExpression), e.g. `(0, TABLE[reg[1]])(m)`.
 *   - dispatch functions (pR/pi): the functions that contain such a dispatch on
 *     the handler table. The two forms are distinguished by the sequence prefix:
 *       pR -> prefix is the numeric literal 0        `(0, TABLE[reg])(m)`
 *       pi -> prefix is a local identifier           `(loc, TABLE[reg])(m)`
 *   - caller (gbb): the function that invokes the dispatch functions, guarded by
 *     a `program.length === 0` check (empty program -> pi, else -> pR).
 *   - entry (pV): the function containing `new <MachineClass>(...)` and a call to
 *     the caller (gbb).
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

// Discover the handler table + the two dispatch functions.
function discoverDispatch(ast) {
  const tables = findArrayTables(ast);
  const tableNames = new Set(tables.map((t) => t.name));
  const calls = findDispatchCalls(ast);

  // A handler-table dispatch is a detached call on a known array table whose
  // index is a register read (not a constant).
  const handlerCalls = calls.filter(
    (c) => tableNames.has(c.tableName) && c.indexIsRegister,
  );

  if (handlerCalls.length === 0) {
    throw new UnsupportedAnchor('handler_table_dispatch', {
      arrayTables: tables.length,
      detachedCalls: calls.length,
      registerIndexedOnTable: 0,
    });
  }

  // The handler table is the table referenced by these register-indexed calls.
  const handlerTableNames = [...new Set(handlerCalls.map((c) => c.tableName))];
  if (handlerTableNames.length !== 1) {
    throw new UnsupportedAnchor('handler_table', {
      candidateTables: handlerTableNames.length,
    });
  }
  const tableName = handlerTableNames[0];
  const table = tables.find((t) => t.name === tableName);

  // Split the dispatch calls by sequence prefix shape:
  //   pR form: prefix is exactly [0] (numeric literal zero)
  //   pi form: prefix is exactly [Identifier] (a local, not a literal)
  const onHandler = handlerCalls.filter((c) => c.tableName === tableName);
  const pRForm = [];
  const piForm = [];
  for (const c of onHandler) {
    if (c.prefixNodes.length === 1 && isNumericLiteral(c.prefixNodes[0], 0)) {
      pRForm.push(c);
    } else if (c.prefixNodes.length === 1 && isIdentifier(c.prefixNodes[0])) {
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
    pR, // { name, node, call }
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
      // pR is passed through a wrapper (Q(..., pR, ...)); count a bare reference.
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
    const arityMatches = piArity === null || piCallArity === null || piCallArity === piArity;
    if (refsPR && piCallArity !== null && arityMatches) {
      candidates.push({ name: fn.id.name, node: fn, hasLengthZero, piCallArity });
    }
  }

  if (candidates.length === 0) {
    throw new UnsupportedAnchor('caller', { pRName, piName, piArity, candidates: 0 });
  }
  // Prefer candidates that have the length guard; among those, exactly one is
  // expected. If several remain, prefer the guarded one(s) and take the first,
  // but record the candidate count for diagnostics.
  const withGuard = candidates.filter((c) => c.hasLengthZero);
  const pool = withGuard.length ? withGuard : candidates;
  const chosen = pool[0];
  return {
    name: chosen.name,
    node: chosen.node,
    hasLengthZero: chosen.hasLengthZero,
    candidateCount: candidates.length,
    guardedCount: withGuard.length,
  };
}

// Discover the entry (pV): a function containing `new <Class>(...)` and a
// reference to the caller (gbb). The machine class is the NewExpression callee.
function discoverEntry(ast, caller) {
  const callerName = caller.name;
  const fnNodes = [];
  walk(ast, (node) => {
    if (node.type === 'FunctionDeclaration' && node.id) fnNodes.push(node);
  });

  const candidates = [];
  for (const fn of fnNodes) {
    let machineClass = null;
    let newNode = null;
    let refsCaller = false;
    walk(fn.body, (n) => {
      if (n.type === 'NewExpression' && isIdentifier(n.callee)) {
        // pick the first class construction in the function
        if (!machineClass) {
          machineClass = n.callee.name;
          newNode = n;
        }
      }
      if (isIdentifier(n, callerName)) refsCaller = true;
    });
    if (machineClass && refsCaller) {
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
};
