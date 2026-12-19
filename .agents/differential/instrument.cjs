const acorn = require('acorn');

const RUNTIME = String.raw`
const __trace = (() => {
  const events = [];
  let truncated = false;
  let limit = 4096;
  const kind = (value) => {
    if (value === undefined) return 0;
    if (value === null) return 1;
    if (typeof value === 'boolean') return 2;
    if (typeof value === 'number') return 3;
    if (typeof value === 'string') return 4;
    if (Array.isArray(value)) return 5;
    if (typeof value === 'function') return 7;
    if (typeof value === 'object') return 6;
    return 8;
  };
  const hash = (value) => {
    const text = String(value);
    let result = 2166136261;
    for (let index = 0; index < text.length; index += 1) {
      result ^= text.charCodeAt(index);
      result = Math.imul(result, 16777619);
    }
    return result >>> 0;
  };
  const record = (eventKind, target, key, valueKind, argc, site) => {
    if (events.length >= limit) {
      truncated = true;
      return;
    }
    events.push([events.length, eventKind, kind(target), hash(key), valueKind, argc, site]);
  };
  return {
    events,
    setLimit(value) { limit = value; },
    get truncated() { return truncated; },
    memberGet(target, key, site) {
      const value = target[key];
      record(1, target, key, kind(value), 0, site);
      return value;
    },
    memberCall(target, key, args, site) {
      const value = target[key];
      const tableCall = typeof key === 'number' && Number.isInteger(key) && key >= 0 && key <= 255;
      record(tableCall ? 4 : 2, target, key, tableCall ? key : kind(value), args.length, site);
      return value.apply(target, args);
    },
    sequenceCall(target, key, args, site) {
      const value = target[key];
      const tableCall = typeof key === 'number' && Number.isInteger(key) && key >= 0 && key <= 255;
      record(tableCall ? 4 : 2, target, key, tableCall ? key : kind(value), args.length, site);
      return value.apply(undefined, args);
    },
    memberSet(target, key, value, site) {
      record(3, target, key, kind(value), 0, site);
      target[key] = value;
      return value;
    },
  };
})();
`;

function rewriteExpression(source) {
  return rewrite(`(${source})`);
}

function rewrite(source) {
  const ast = acorn.parse(source, {
    ecmaVersion: 'latest',
    sourceType: 'script',
    allowHashBang: true,
  });
  const edits = [];

  function visit(node, parent, assignmentTarget) {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'ChainExpression' || assignmentTarget) return;

    if (node.type === 'CallExpression' && node.callee.type === 'MemberExpression' && !node.callee.optional) {
      const member = node.callee;
      const object = rewriteExpression(source.slice(member.object.start, member.object.end));
      const key = member.computed
        ? rewriteExpression(source.slice(member.property.start, member.property.end))
        : JSON.stringify(member.property.name ?? member.property.value);
      const args = node.arguments.map((arg) => {
        const expression = arg.type === 'SpreadElement' ? arg.argument : arg;
        const rewritten = rewriteExpression(source.slice(expression.start, expression.end));
        return arg.type === 'SpreadElement' ? `...${rewritten}` : rewritten;
      }).join(',');
      edits.push({ start: node.start, end: node.end, text: `__trace.memberCall((${object}),(${key}),[${args}],${node.start})` });
      return;
    }

    if (node.type === 'CallExpression' && node.callee.type === 'SequenceExpression') {
      const expressions = node.callee.expressions;
      const member = expressions[expressions.length - 1];
      if (member.type === 'MemberExpression' && !member.optional) {
        const object = rewriteExpression(source.slice(member.object.start, member.object.end));
        const key = member.computed
          ? rewriteExpression(source.slice(member.property.start, member.property.end))
          : JSON.stringify(member.property.name ?? member.property.value);
        const args = node.arguments.map((arg) => {
          const expression = arg.type === 'SpreadElement' ? arg.argument : arg;
          const rewritten = rewriteExpression(source.slice(expression.start, expression.end));
          return arg.type === 'SpreadElement' ? `...${rewritten}` : rewritten;
        }).join(',');
        const prefix = expressions.slice(0, -1).map((expression) =>
          rewriteExpression(source.slice(expression.start, expression.end))
        ).join(',');
        edits.push({ start: node.start, end: node.end, text: `(${prefix},__trace.sequenceCall((${object}),(${key}),[${args}],${node.start}))` });
        return;
      }
    }

    if (node.type === 'AssignmentExpression' && node.operator === '=' && node.left.type === 'MemberExpression' && !node.left.optional) {
      const member = node.left;
      const object = rewriteExpression(source.slice(member.object.start, member.object.end));
      const key = member.computed
        ? rewriteExpression(source.slice(member.property.start, member.property.end))
        : JSON.stringify(member.property.name ?? member.property.value);
      const right = rewriteExpression(source.slice(node.right.start, node.right.end));
      edits.push({ start: node.start, end: node.end, text: `__trace.memberSet((${object}),(${key}),(${right}),${node.start})` });
      return;
    }

    if (node.type === 'MemberExpression' && !node.optional) {
      if (parent && ((parent.type === 'NewExpression' && parent.callee === node) || parent.type === 'AssignmentExpression' || parent.type === 'UpdateExpression' || parent.type === 'DeleteExpression')) return;
      const object = rewriteExpression(source.slice(node.object.start, node.object.end));
      const key = node.computed
        ? rewriteExpression(source.slice(node.property.start, node.property.end))
        : JSON.stringify(node.property.name ?? node.property.value);
      edits.push({ start: node.start, end: node.end, text: `__trace.memberGet((${object}),(${key}),${node.start})` });
      return;
    }

    for (const [key, value] of Object.entries(node)) {
      if (['start', 'end', 'type', 'loc', 'range'].includes(key)) continue;
      const childTarget = (key === 'id' && node.type === 'VariableDeclarator')
        || (key === 'left' && ['ForOfStatement', 'ForInStatement', 'AssignmentExpression', 'AssignmentPattern'].includes(node.type))
        || (key === 'argument' && ['UpdateExpression', 'DeleteExpression', 'RestElement'].includes(node.type))
        || (key === 'callee' && node.type === 'NewExpression');
      if (Array.isArray(value)) {
        for (const child of value) visit(child, node, assignmentTarget || childTarget);
      } else if (value && typeof value === 'object' && typeof value.type === 'string') {
        visit(value, node, assignmentTarget || childTarget);
      }
    }
  }

  visit(ast, null, false);
  edits.sort((left, right) => right.start - left.start || right.end - left.end);
  let output = source;
  for (const edit of edits) {
    output = `${output.slice(0, edit.start)}${edit.text}${output.slice(edit.end)}`;
  }
  return output;
}

function instrument(source, options = {}) {
  const scriptHash = options.scriptHash ?? '';
  const limit = options.limit === undefined ? '' : `__trace.setLimit(${JSON.stringify(options.limit)});\n`;
  return `const __TRACE_SCRIPT_HASH = ${JSON.stringify(scriptHash)};\n${RUNTIME}\n${limit}${rewrite(source)}\n;setTimeout(() => console.log('__CF_TRACE__' + JSON.stringify({ script_hash: __TRACE_SCRIPT_HASH, events: __trace.events, truncated: __trace.truncated })), 0);`;
}

module.exports = { instrument };
