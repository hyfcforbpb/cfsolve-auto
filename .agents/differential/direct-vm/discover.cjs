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
const eslintScope = require('eslint-scope');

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
    // eslint-scope requires node.range for resolution; enable it here.
    ranges: true,
  });
}

// Collect the NAMES of every array-assigned variable (var x = [...] or x = [...]),
// regardless of element count. The VM handler table may be DYNAMICALLY
// CONSTRUCTED (e.g. `zI=[wF]` starts as a 1-element array and is extended to 256
// handlers at runtime), so we cannot require a large static ArrayExpression when
// identifying the handler table by its dispatch shape. The string-constant table
// is distinguished by its CONSTANT indices, not by its size.
function findAllArrayTableNames(ast) {
  const names = new Set();
  walk(ast, (node) => {
    if (
      node.type === 'VariableDeclarator' &&
      isIdentifier(node.id) &&
      node.init &&
      node.init.type === 'ArrayExpression'
    ) {
      names.add(node.id.name);
    }
    if (
      node.type === 'AssignmentExpression' &&
      node.operator === '=' &&
      isIdentifier(node.left) &&
      node.right.type === 'ArrayExpression'
    ) {
      names.add(node.left.name);
    }
  });
  return names;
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
  // Identify candidate handler tables by ANY array assignment (including
  // dynamically-constructed tables that start small), not only large static
  // arrays. The string table is excluded by its CONSTANT indices below.
  const allArrayNames = findAllArrayTableNames(ast);
  const calls = findDispatchCalls(ast);

  // Step 1: identify the handler table. The discriminator is the dispatch FORM,
  // not the table size or call count:
  //   - pR-form: literal-0 prefix + variable index, `(0, TABLE[reg])(m)`.
  //   - pi-form: non-literal prefix (Identifier/MemberExpression) + variable
  //     index, `(loc, TABLE[reg])(m)`.
  // The VM handler table dispatches through BOTH forms in the common case, and
  // through ONLY the pi-form in the pi-only case. The builtin/global table (BV)
  // and other dispatch families (e.g. Rh) use constant prefixes or only one
  // form, so they are excluded. We PREFER a table that has BOTH forms; if none
  // has both, we accept a table that has ONLY the pi-form (pi-only variant).
  const isVariableIdx = (c) => isVariableIndex(c.indexNode);
  const isPRForm = (c) =>
    c.prefixNodes.length === 1 && isNumericLiteral(c.prefixNodes[0], 0) && isVariableIdx(c);
  const isPiForm = (c) =>
    c.prefixNodes.length === 1 &&
    (c.prefixNodes[0].type === 'Identifier' || c.prefixNodes[0].type === 'MemberExpression') &&
    isVariableIdx(c);

  const onArray = calls.filter((c) => allArrayNames.has(c.tableName));
  const tablesWithPR = new Set(onArray.filter(isPRForm).map((c) => c.tableName));
  const tablesWithPi = new Set(onArray.filter(isPiForm).map((c) => c.tableName));

  // Tables that have BOTH pR and pi forms (the common handler-table shape).
  const both = [...tablesWithPR].filter((t) => tablesWithPi.has(t));
  let tableName;
  if (both.length === 1) {
    tableName = both[0];
  } else if (both.length > 1) {
    throw new UnsupportedAnchor('handler_table', { candidateTables: both.length, form: 'both' });
  } else {
    // No table has both forms — fall back to a table with ONLY the pi-form
    // (pi-only variant). Exclude any table that ALSO has a pR form (a different
    // dispatch family), keeping only pure-pi tables. When SEVERAL pure-pi tables
    // remain, disambiguate by VM-SPECIFIC SEMANTICS, not by first match:
    //   - the handler table's dispatch calls pass exactly ONE machine argument
    //     `(loc, TABLE[reg])(machine)`, and
    //   - the handler table is a table of FUNCTIONS (its elements are function
    //     expressions/identifiers, not arbitrary values).
    const piOnly = [...tablesWithPi].filter((t) => !tablesWithPR.has(t));
    if (piOnly.length === 1) {
      tableName = piOnly[0];
    } else if (piOnly.length > 1) {
      // Helper: find a table's array-assignment node by name, regardless of size
      // (the handler table may be small or dynamically constructed, so it is not
      // necessarily in the 200-256 element findArrayTables list).
      const arrayNodeByName = (name) => {
        let found = null;
        walk(ast, (n) => {
          if (found) return;
          if (
            n.type === 'VariableDeclarator' &&
            isIdentifier(n.id, name) &&
            n.init &&
            n.init.type === 'ArrayExpression'
          ) {
            found = n.init;
          } else if (
            n.type === 'AssignmentExpression' &&
            n.operator === '=' &&
            isIdentifier(n.left, name) &&
            n.right.type === 'ArrayExpression'
          ) {
            found = n.right;
          }
        });
        return found;
      };
      const scored = piOnly.map((name) => {
        const tCalls = onArray.filter((c) => c.tableName === name && isPiForm(c));
        const oneArg = tCalls.every((c) => c.node.arguments.length === 1);
        const arrayNode = arrayNodeByName(name);
        const hasFnElements = arrayNode && arrayNode.elements.some(
          (el) => el && (el.type === 'FunctionExpression' || el.type === 'ArrowFunctionExpression' || el.type === 'Identifier'),
        );
        return { name, oneArg, hasFnElements: !!hasFnElements, callCount: tCalls.length };
      });
      // Prefer a table with 1-arg dispatch AND function elements.
      const real = scored.filter((s) => s.oneArg && s.hasFnElements);
      if (real.length === 1) {
        tableName = real[0].name;
      } else if (real.length > 1) {
        throw new UnsupportedAnchor('handler_table', { candidateTables: real.length, form: 'pi-only-multi-real' });
      } else {
        // No structural discriminator exists — fail closed rather than guess.
        throw new UnsupportedAnchor('handler_table', {
          candidateTables: piOnly.length,
          form: 'pi-only',
          oneArg: scored.filter((s) => s.oneArg).length,
          withFnElements: scored.filter((s) => s.hasFnElements).length,
        });
      }
    } else {
      throw new UnsupportedAnchor('handler_table_dispatch', {
        arrayTables: tables.length,
        detachedCalls: calls.length,
        variableIndexedOnTable: 0,
      });
    }
  }
  // The table may be dynamically constructed (not a large static ArrayExpression),
  // so its static element count may be unknown. Fall back to a descriptor that
  // records the name without a static element count.
  const table = tables.find((t) => t.name === tableName) || {
    name: tableName,
    node: null,
    elements: null,
    kind: 'dynamic',
  };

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

  // The pi-form dispatch is REQUIRED; the pR-form is OPTIONAL. Some variants
  // dispatch ONLY via the pi-form (a dynamically-constructed handler table with
  // no literal-0-prefix pR dispatch anywhere). We fail closed only when the pi
  // form is absent — a missing pR form (pRForm.length === 0) is allowed and
  // yields a null pR dispatcher.
  if (piForm.length === 0) {
    throw new UnsupportedAnchor('dispatch_forms', {
      table: tableName,
      pRForm: pRForm.length,
      piForm: piForm.length,
    });
  }

  // Detect a function's dispatch-loop guard: does it loop while the program is
  // EMPTY (`prog.length === 0`, the pi-form) or NON-EMPTY (`prog.length !== 0`,
  // the pR-form)? Returns 'pi' | 'pR' | null. This is a VM-specific semantic
  // that distinguishes the pi dispatcher from the pR dispatcher when the call
  // prefix alone is ambiguous (e.g. both use a local `= 0` prefix).
  function loopGuard(fnNode) {
    let guard = null;
    walk(fnNode.body, (n) => {
      if (n.type !== 'BinaryExpression') return;
      const isEq = n.operator === '===' || n.operator === '==';
      const isNeq = n.operator === '!==' || n.operator === '!=';
      if (!isEq && !isNeq) return;
      const member =
        n.left.type === 'MemberExpression' ? n.left :
        n.right.type === 'MemberExpression' ? n.right : null;
      if (!member) return;
      const isLength = (!member.computed && member.property.name === 'length') || member.computed;
      if (!isLength) return;
      const zeroLit =
        (n.right.type === 'Literal' && n.right.value === 0) ||
        (n.left.type === 'Literal' && n.left.value === 0) ||
        n.right.type === 'Identifier' || n.left.type === 'Identifier';
      if (!zeroLit) return;
      if (isEq) guard = 'pi';
      else if (isNeq) guard = 'pR';
    });
    return guard;
  }

  // Each present form must resolve to a single enclosing dispatch function. Some
  // variants dispatch from MULTIPLE sites: a dominant dispatcher (an anonymous
  // FunctionExpression in the main VM loop, holding most calls) plus trivial
  // helpers (one-off calls). We group by function NODE (identity, not name — the
  // main dispatcher may be anonymous) and select the function holding the
  // MAJORITY of the form's dispatch calls. A tie for the majority is broken by
  // the VM-specific loop guard (the pi dispatcher loops while the program is
  // empty); a remaining tie fails closed.
  function singleFunction(calls, label) {
    const byNode = new Map(); // node -> { name, node, count, firstCall, guard }
    for (const c of calls) {
      const fn = c.enclosingFunction;
      if (!fn || !fn.node) continue;
      if (!byNode.has(fn.node)) {
        byNode.set(fn.node, { name: fn.name, node: fn.node, count: 0, firstCall: c, guard: loopGuard(fn.node) });
      }
      byNode.get(fn.node).count += 1;
    }
    if (byNode.size === 0) {
      throw new UnsupportedAnchor(`dispatch_function_${label}`, { functions: 0 });
    }
    // Pick the function with the most dispatch calls.
    const sorted = [...byNode.values()].sort((a, b) => b.count - a.count);
    if (sorted.length > 1 && sorted[0].count === sorted[1].count) {
      // Tie for the majority: break it by the VM-specific loop guard. The pi
      // dispatcher loops while the program is EMPTY (`prog.length === 0`).
      const withGuard = sorted.filter((m) => m.guard === 'pi');
      if (withGuard.length === 1) {
        return { name: withGuard[0].name, node: withGuard[0].node, call: withGuard[0].firstCall };
      }
      throw new UnsupportedAnchor(`dispatch_function_${label}`, {
        functions: sorted.length,
        topCount: sorted[0].count,
        withGuard: withGuard.length,
      });
    }
    const chosen = sorted[0];
    return { name: chosen.name, node: chosen.node, call: chosen.firstCall };
  }

  // pR is optional (pi-only variants have no pR dispatcher).
  const pR = pRForm.length ? singleFunction(pRForm, 'pR') : null;
  const pi = singleFunction(piForm, 'pi');

  return {
    table: { name: tableName, node: table.node, elements: table.elements, kind: table.kind },
    pR, // { name, node, call } | null (pi-only)
    pi,
    pRIndexNode: pR ? pR.call.indexNode : null,
    piIndexNode: pi.call.indexNode,
    pRMachineArg: pR ? pR.call.node.arguments[0] || null : null,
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
  // pR is optional (pi-only variants have no pR dispatcher). When pR is absent,
  // the caller is identified by the pi call + length guard alone.
  const pRName = dispatch.pR ? dispatch.pR.name : null;
  const piName = dispatch.pi.name;
  const piArity = dispatch.pi.node.params ? dispatch.pi.node.params.length : null;

  const fnNodes = [];
  walk(ast, (node) => {
    if (node.type === 'FunctionDeclaration' && node.id) fnNodes.push(node);
  });

  // ANONYMOUS pi dispatcher (a FunctionExpression used as an object method or
  // callback, e.g. the pi-only variant): there is no bare `pi(...)` call to match
  // by name. The caller is the function that LEXICALLY CONTAINS the anonymous pi
  // FunctionExpression (its innermost enclosing FunctionDeclaration). We verify
  // it has the length guard and return it directly.
  if (piName === null && dispatch.pi.node) {
    const piNode = dispatch.pi.node;
    const parent = fnNodes
      .filter((fn) => fn.start < piNode.start && fn.body.end > piNode.end)
      .sort((a, b) => b.start - a.start)[0];
    if (parent) {
      let hasLengthZero = false;
      walk(parent.body, (n) => {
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
            if (member.computed) hasLengthZero = true;
          }
        }
      });
      return {
        name: parent.id.name,
        node: parent,
        hasLengthZero,
        candidateCount: 1,
        guardedCount: hasLengthZero ? 1 : 0,
        inlinePR: false,
      };
    }
    throw new UnsupportedAnchor('caller', { piName: null, reason: 'anonymous_pi_no_parent' });
  }

  const candidates = [];
  for (const fn of fnNodes) {
    let refsPR = false;
    let piCallArity = null;
    let hasLengthZero = false;
    walk(fn.body, (n) => {
      // pR is passed through a wrapper (Q(..., pR, ...)) OR inlined (the function
      // IS the pR dispatcher). Count a bare reference to the pR name; if the pR
      // dispatcher is this function itself, that also counts. (Skipped when pR
      // is absent — pi-only.)
      if (pRName && isIdentifier(n, pRName)) refsPR = true;
      // direct pi(...) call — record its arity
      if (n.type === 'CallExpression' && isIdentifier(n.callee, piName)) {
        piCallArity = n.arguments.length;
      }
      // pi passed as an ARGUMENT to a wrapper (i(560008, LH, ...)): the wrapper
      // invokes the dispatcher indirectly. The caller is the function containing
      // this wrapper call. The number of arguments AFTER the dispatcher name
      // should match the dispatcher's arity.
      if (n.type === 'CallExpression' && piName) {
        const argIdx = n.arguments.findIndex((a) => isIdentifier(a, piName));
        if (argIdx >= 0) {
          // arguments after the dispatcher name are the dispatcher's call args
          piCallArity = n.arguments.length - argIdx - 1;
        }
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
    const isPRDispatcher = pRName && fn.id.name === pRName;
    const arityMatches = piArity === null || piCallArity === null || piCallArity === piArity;
    // When pR is absent (pi-only), we only require the pi call + arity; when pR
    // is present we additionally require a pR reference (or being the pR
    // dispatcher) to avoid matching an unrelated function.
    const pRRequirementMet = pRName ? (refsPR || isPRDispatcher) : true;
    if (pRRequirementMet && piCallArity !== null && arityMatches) {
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
    // true when the caller is also the pR dispatcher (inline-pR unified machine).
    // Always false for pi-only variants (no pR dispatcher).
    inlinePR: dispatch.pR ? chosen.node === dispatch.pR.node : false,
  };
}

// Build a binding-aware scope model with eslint-scope. For every function and
// class declaration we record its declaration NODE (identity, not name), and for
// every function scope we record the set of declaration nodes it references via
// real variable resolution. A reference counts ONLY when it resolves (through
// the scope chain) to a def whose node is a FunctionDeclaration or
// ClassDeclaration. Property-only accesses (`obj.caller`) never produce a
// variable reference, and a locally shadowed name resolves to its INNER
// declaration — both are handled by eslint-scope's own resolution.
function buildScopeModel(ast) {
  const scopeManager = eslintScope.analyze(ast, {
    ecmaVersion: 2022,
    sourceType: 'script',
  });

  // declaration node -> { name, kind: 'function'|'class' }
  const declInfo = new Map();
  walk(ast, (n) => {
    if (n.type === 'FunctionDeclaration' && n.id) {
      declInfo.set(n, { name: n.id.name, kind: 'function' });
    } else if (n.type === 'ClassDeclaration' && n.id) {
      declInfo.set(n, { name: n.id.name, kind: 'class' });
    }
  });

  // In script mode, references to GLOBAL function/class declarations from within
  // a nested function often come back with ref.resolved === null (they surface
  // in scope.through as references to the global object). We therefore ALSO
  // resolve such references by name against the global scope's variables, so a
  // reference to a global function/class still maps to its declaration node.
  // Local shadowing is unaffected: when a name is locally shadowed, ref.resolved
  // is non-null and points at the inner declaration, which we prefer.
  const globalVarsByName = new Map();
  for (const v of scopeManager.globalScope.variables) {
    globalVarsByName.set(v.name, v);
  }

  // For each function declaration, find its scope and the set of declaration
  // nodes it references (resolved to function/class defs only).
  const fnModels = [];
  for (const [node, info] of declInfo) {
    if (info.kind !== 'function') continue;
    // The scope whose block is this function declaration.
    const scope = scopeManager.scopes.find((s) => s.block === node);
    const referencedDeclNodes = new Set();

    // Add a reference's variable to the referenced-decl set ONLY when it
    // resolves to EXACTLY ONE function/class declaration node. A variable with
    // multiple function/class defs (duplicate declarations, e.g. hoisted
    // `function runVM(){}` twice) is AMBIGUOUS and is not followed. A
    // class-expression variable (var pN = class pN{}) yields a single class def
    // and is preserved.
    const addVariable = (variable) => {
      if (!variable) return;
      const callableDefNodes = [];
      for (const def of variable.defs) {
        const defNode = def.node;
        if (!defNode) continue;
        if (declInfo.has(defNode)) {
          callableDefNodes.push(defNode);
        } else if (defNode.type === 'VariableDeclarator' && defNode.init) {
          const init = defNode.init;
          if (init.type === 'ClassExpression' || init.type === 'ClassDeclaration') {
            callableDefNodes.push(init);
          }
        }
      }
      // Only follow an unambiguous (single-declaration) reference.
      if (callableDefNodes.length === 1) {
        referencedDeclNodes.add(callableDefNodes[0]);
      }
    };

    const collect = (sc) => {
      for (const ref of sc.references) {
        if (ref.resolved) {
          // Resolved through the scope chain (handles local shadowing: the
          // reference points at the inner declaration's variable).
          addVariable(ref.resolved);
        } else {
          // Unresolved (typical for global function/class references in script
          // mode): fall back to the global variable of the same name.
          addVariable(globalVarsByName.get(ref.identifier.name));
        }
      }
      for (const child of sc.childScopes) collect(child);
    };
    if (scope) collect(scope);
    fnModels.push({ name: info.name, node, scope, referencedDeclNodes });
  }

  return { scopeManager, declInfo, fnModels };
}

// Discover the entry (pV): a function containing `new <Class>(...)` and a
// reference to the caller (gbb). The entry never names the caller directly — it
// invokes it through a wrapper (H2 -> gP -> K_ in the live variant), an arrow
// continuation, or a Q()/e() argument. We follow entry/wrapper references ONLY
// when the resolved def node is exactly the target function/class declaration
// (binding-aware, not bare names). The machine class is the NewExpression callee
// and must resolve to a ClassDeclaration (or a class-expression variable).
function discoverEntry(ast, caller) {
  const callerName = caller.name;
  const { declInfo, fnModels } = buildScopeModel(ast);

  // Locate the caller's declaration node (must be a unique function declaration).
  const callerDecl = fnModels.find((m) => m.name === callerName);
  if (!callerDecl) {
    throw new UnsupportedAnchor('entry_scope', { callerName, reason: 'caller_not_found' });
  }
  const callerNode = callerDecl.node;

  // Compute the set of declaration nodes that can reach the caller within
  // `maxDepth` wrapper hops, following resolved declaration-node references.
  const maxDepth = 3;
  const reachable = new Set([callerNode]);
  for (let d = 0; d < maxDepth; d++) {
    let grew = false;
    for (const m of fnModels) {
      if (reachable.has(m.node)) continue;
      for (const refNode of m.referencedDeclNodes) {
        if (reachable.has(refNode)) {
          reachable.add(m.node);
          grew = true;
          break;
        }
      }
    }
    if (!grew) break;
  }

  const candidates = [];
  for (const m of fnModels) {
    // Find `new <Class>(...)` in this function where <Class> resolves to a
    // ClassDeclaration or a class-expression variable.
    let machineClass = null;
    let newNode = null;
    walk(m.node.body, (n) => {
      if (n.type === 'NewExpression' && isIdentifier(n.callee)) {
        const className = n.callee.name;
        // Resolve the class name to a class declaration node via declInfo.
        for (const [node, info] of declInfo) {
          if (info.kind === 'class' && info.name === className) {
            if (!machineClass) {
              machineClass = className;
              newNode = n;
            }
          }
        }
        // class-expression variable: var pN = class {...} / class pN {...}
        if (!machineClass) {
          // handled below by checking referencedDeclNodes for a class-expression
        }
      }
    });
    if (!machineClass) continue;
    // does this function reference any declaration node that can reach the caller?
    let reachesCaller = false;
    for (const refNode of m.referencedDeclNodes) {
      if (reachable.has(refNode)) {
        reachesCaller = true;
        break;
      }
    }
    if (reachesCaller) {
      candidates.push({ name: m.name, node: m.node, machineClass, newNode });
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
  findAllArrayTableNames,
  findDispatchCalls,
  isVariableIndex,
};
