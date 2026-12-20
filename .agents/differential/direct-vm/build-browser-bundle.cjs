#!/usr/bin/env node
/**
 * build-browser-bundle.cjs — Create a self-contained browser bundle of
 * probe-instrument.cjs + discover.cjs + their dependencies (acorn, eslint-scope).
 *
 * This bundle is injected via Page.addScriptToEvaluateOnNewDocument to intercept
 * dynamic code generation (Function, Blob, eval) and instrument generated code
 * before execution.
 *
 * Usage: node build-browser-bundle.cjs -o out/browser-bundle.js
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');

const HERE = __dirname;

// Read all the source files and strip shebang lines
function readAndStripShebang(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  return content.replace(/^#!.*\n/, '');
}

const acornSrc = readAndStripShebang(path.join(HERE, 'node_modules', 'acorn', 'dist', 'acorn.js'));
const eslintScopeSrc = readAndStripShebang(path.join(HERE, 'node_modules', 'eslint-scope', 'dist', 'eslint-scope.cjs'));
const estraverseSrc = readAndStripShebang(path.join(HERE, 'node_modules', 'estraverse', 'estraverse.js'));
const esrecurseSrc = readAndStripShebang(path.join(HERE, 'node_modules', 'esrecurse', 'esrecurse.js'));
const discoverSrc = readAndStripShebang(path.join(HERE, 'discover.cjs'));
const probeInstrumentSrc = readAndStripShebang(path.join(HERE, 'probe-instrument.cjs'));

// Create a minimal CommonJS-like module system for the browser
const moduleSystem = `
(function() {
  'use strict';

  // Minimal CommonJS module system for browser
  var __modules = {};
  var __cache = {};

  function __require(id) {
    if (__cache[id]) return __cache[id].exports;
    if (!__modules[id]) throw new Error('Module not found: ' + id);
    var module = { exports: {} };
    __cache[id] = module;
    __modules[id].call(module.exports, module, module.exports, __require);
    return module.exports;
  }

  // Register modules
  __modules['acorn'] = function(module, exports, require) {
    ${acornSrc}
  };

  __modules['estraverse'] = function(module, exports, require) {
    ${estraverseSrc}
  };

  __modules['esrecurse'] = function(module, exports, require) {
    ${esrecurseSrc.replace("require('./package.json').version", "'4.3.0'")}
  };

  __modules['eslint-scope'] = function(module, exports, require) {
    ${eslintScopeSrc}
  };

  __modules['discover'] = function(module, exports, require) {
    var acorn = require('acorn');
    var eslintScope = require('eslint-scope');
    ${discoverSrc.replace("const acorn = require('acorn');", '').replace("const eslintScope = require('eslint-scope');", '')}
  };

  __modules['probe-instrument'] = function(module, exports, require) {
    var discover = require('discover');
    var parseScript = discover.parseScript;
    var matchDetachedTableCall = discover.matchDetachedTableCall;
    ${probeInstrumentSrc
      .replace("const fs = require('node:fs');", '')
      .replace("const path = require('node:path');", '')
      .replace("const { parseScript, matchDetachedTableCall } = require('./discover.cjs');", '')
      .replace(/if \(require\.main === module\) main\(\);/, '')
      .replace(/function main\(\) \{[\s\S]*?\n\}/, '')
      // Make PROBE_RECORDER work in both browser and Node.js VM contexts
      .replace(/window\.__vmProbe/g, '(typeof window !== "undefined" ? window : globalThis).__vmProbe')
    }
  };

  // Export to window
  window.__vmInstrument = {
    discover: __require('discover'),
    probeInstrument: __require('probe-instrument'),
    acorn: __require('acorn'),
  };
})();
`;

// The dynamic code interceptor
const interceptor = `
(function() {
  'use strict';

  if (window.__vmDynamicInterceptorInstalled) return;
  window.__vmDynamicInterceptorInstalled = true;

  // Wait for the instrument module to be available
  function instrumentSource(source, isFunctionBody) {
    if (!window.__vmInstrument || !window.__vmInstrument.probeInstrument) {
      console.warn('[vm-interceptor] Instrument module not ready, passing through');
      return source;
    }
    try {
      console.log('[vm-interceptor] Instrumenting source (isFunctionBody=' + isFunctionBody + '), length:', source.length);
      var result;
      if (isFunctionBody) {
        // For Function constructor body, we need to instrument the code as a function body.
        // The PROBE_RECORDER is an IIFE that must run at the top level, not inside a function.
        // So we instrument the source as-is (acorn can parse function bodies with return).
        // We use a workaround: wrap in a function expression, instrument, then extract.
        var wrappedSource = '(function(){' + source + '})';
        var instrumented = window.__vmInstrument.probeInstrument.instrument(wrappedSource);
        console.log('[vm-interceptor] Instrumented dynamic code, hooks:', instrumented.callCount);

        // The instrumented code is: PROBE_RECORDER + '(function(){...instrumented body...})'
        // PROBE_RECORDER is also an IIFE starting with '(function(){', so we need to find
        // the SECOND occurrence (the wrapped user code).
        // Find the end of PROBE_RECORDER by looking for '})();' followed by '(function(){'
        var recorderEndMarker = '})();';
        var recorderEndIdx = instrumented.code.indexOf(recorderEndMarker);
        if (recorderEndIdx >= 0) {
          var afterRecorder = recorderEndIdx + recorderEndMarker.length;
          var recorder = instrumented.code.substring(0, afterRecorder);
          var functionPart = instrumented.code.substring(afterRecorder).trim();
          // Extract the function body
          var match = functionPart.match(/^\\(function\\(\\)\\{([\\s\\S]*)\\}\\)$/);
          if (match) {
            // Return ONLY the body (without the wrapping function and WITHOUT the recorder)
            // The recorder will be executed separately before the function is called
            return match[1];
          }
        }
        return instrumented.code;
      } else {
        result = window.__vmInstrument.probeInstrument.instrument(source);
        console.log('[vm-interceptor] Instrumented dynamic code, hooks:', result.callCount);
        return result.code;
      }
    } catch (e) {
      console.warn('[vm-interceptor] Instrumentation failed:', e.message);
      return source;
    }
  }

  // Save original eval before wrapping
  var originalEval = window.eval;

  // Execute PROBE_RECORDER once at interceptor installation
  if (window.__vmInstrument && window.__vmInstrument.probeInstrument) {
    var recorder = window.__vmInstrument.probeInstrument.PROBE_RECORDER;
    if (recorder) {
      try {
        console.log('[vm-interceptor] Executing PROBE_RECORDER, length:', recorder.length);
        originalEval(recorder);
        console.log('[vm-interceptor] PROBE_RECORDER executed at installation');
        console.log('[vm-interceptor] __vmProbe type after execution:', typeof window.__vmProbe);
      } catch (e) {
        console.warn('[vm-interceptor] Failed to execute PROBE_RECORDER:', e.message);
      }
    }
  }

  // Wrap Function constructor
  var OriginalFunction = window.Function;
  window.Function = function() {
    var args = Array.prototype.slice.call(arguments);
    if (args.length > 0) {
      var bodyIndex = args.length - 1;
      var originalBody = args[bodyIndex];

      // Instrument the body (without prepending recorder)
      var instrumentedBody = instrumentSource(originalBody, true);
      args[bodyIndex] = instrumentedBody;
    }
    return OriginalFunction.apply(this, args);
  };
  window.Function.prototype = OriginalFunction.prototype;
  Object.setPrototypeOf(window.Function, OriginalFunction);

  // Wrap eval
  window.eval = function(source) {
    if (typeof source === 'string') {
      source = instrumentSource(source);
    }
    return originalEval.call(this, source);
  };

  // Wrap Blob constructor
  var OriginalBlob = window.Blob;
  window.Blob = function(parts, options) {
    if (parts && parts.length > 0) {
      parts = parts.map(function(part) {
        if (typeof part === 'string') {
          return instrumentSource(part);
        }
        return part;
      });
    }
    return new OriginalBlob(parts, options);
  };
  window.Blob.prototype = OriginalBlob.prototype;
  Object.setPrototypeOf(window.Blob, OriginalBlob);

  // Wrap URL.createObjectURL to track blob URLs
  var originalCreateObjectURL = URL.createObjectURL;
  URL.createObjectURL = function(blob) {
    var url = originalCreateObjectURL.call(URL, blob);
    console.log('[vm-interceptor] Created object URL for blob');
    return url;
  };

  console.log('[vm-interceptor] Dynamic code interception installed');
})();
`;

// Combine everything
const bundle = moduleSystem + '\n' + interceptor;

// Write output
const args = process.argv.slice(2);
const outIdx = args.indexOf('-o');
const outPath = outIdx >= 0 ? args[outIdx + 1] : path.join(HERE, 'out', 'browser-bundle.js');

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, bundle);

console.log(`Browser bundle written to ${outPath}`);
console.log(`Bundle size: ${bundle.length} bytes`);
