# Cloudflare g-generation Structure Export Design

**Date:** 2026-12-17

**Status:** Superseded before implementation. The user subsequently supplied a real AO3 g-generation handoff with a working VM overlay and deobfuscated evidence, making this exporter unnecessary. The partial tests-only draft was removed; no exporter production code or workflow change is retained.

## Problem

The current `/h/g/` ChallengePage no longer contains the old direct VM runner. Real run `49929645043` proved binary capture works (`1 session / 2 POST`) but extraction has no payload and reports `constructor4=1`, `try_finally=14`, and no old `new_machine/numeric_entry/array_cells` shape. Upstream issue #52 confirms the same generation but offers no implementation.

Implementing a new VM extractor requires the real script's structure. Raw HTML, deobfuscated JavaScript, dynamic URLs, challenge bodies, cookies and browser profiles must not enter the public repository, Actions artifacts or logs. Repeated online guesses are not an acceptable substitute for evidence.

## Chosen Approach

Generate a bounded, normalized AST dependency-closure report inside the GitHub maintenance job, validate it again in Python, and upload only that sanitized report. Download and use the report for the subsequent g-VM design.

Rejected alternatives:

- Upload raw or encrypted captures: still violates the repository's raw-capture boundary.
- Guess another runner wrapper from the error text: already falsified by real capture.
- Embed a JavaScript engine or production browser: violates the lightweight native/no-browser objective and is unnecessary for an analysis spike.

## Report Contents

A report exists only when the old runner is absent and a four-argument `new` constructor is present. It contains:

- `schema: "g-analysis/v1"`.
- The nearest enclosing function of the unique four-argument constructor, as the candidate wrapper.
- A breadth-first dependency closure of the constructor class and directly called functions, depth at most 2, including the run function and direct helpers needed to understand control flow.
- Fixed metadata: dependency depth, node kind, truncation boolean and AST node counts.
- No original identifier, string literal, source text, comment, source span, dynamic URL or raw error text.

AST semantics are retained: node types, declaration/operator kinds, numeric and boolean literals, argument order, switch/try/finally structure, class methods and call relationships. Identifiers are mapped consistently to `id_N`; dynamic strings are mapped consistently to `str_N`. The original mapping is never exported.

## Bounds and Fail-Closed Behavior

- Maximum 24 dependency declarations, BFS depth 2, serialized report 16 MiB, AST depth 256 and AST nodes 400,000.
- Constructor class and direct run helpers are visited before deeper dependencies. Exceeding a bound sets `truncated=true`; exceeding the hard byte/depth/node limit rejects the report.
- Report generation is maintenance-only and best-effort: failure cannot replace or hide the original extraction error and cannot emit raw content.
- Production solving does not call the exporter and gains no browser dependency.

## Two Independent Sanitization Layers

### Rust

Serialize Oxc AST with its `serialize` feature, then recursively:

1. Remove spans, source text and comments.
2. Preserve only AST `type`, `kind` and `operator` strings plus numeric/boolean literals.
3. Replace identifier strings with consistent `id_N` placeholders and all other dynamic strings with consistent `str_N` placeholders.
4. Reject excessive nesting/nodes/bytes and any unsupported residue.

### Python

Before copying a report out of the raw temporary capture:

1. Accept only `sessions/session-*/g-analysis.json` and an explicit CLI `--analysis-out` destination.
2. Enforce the same schema, size/depth/node limits and top-level shape.
3. Recursively require every non-AST string to be an `id_N`/`str_N` placeholder; only AST `type`, `kind` and `operator` strings and numeric strings are exempt.
4. Reject unknown top-level fields, raw paths and any additional files. No candidate artifact list is widened.

## Integration

- `Session::write` may emit `g-analysis.json` beside its raw session only after the existing extraction failed. The raw session remains subject to the existing deletion boundary.
- `normal_chrome --analysis-out` copies validated reports even when capture subsequently fails. Without that flag, no report is exported.
- The Chrome workflow uploads `g-analysis-*` only on failure and only from that explicit directory. Existing success-only sanitized candidate behavior is unchanged.

## Verification

All execution occurs on GitHub Actions:

- Rust unit tests prove canary identifiers/strings/spans are absent, AST relationships survive, dependency order/limits hold and old-runner inputs produce no report.
- Python tests prove valid reports export, raw strings/extra files/oversize/depth/schema violations fail closed, and default CLI emits nothing.
- Full Cargo, Clippy and Python 3.10–3.13 CI must pass.
- One authorized real Chrome ChallengePage run must yield a validated sanitized artifact despite the known extraction failure. The artifact is evidence for the next design, not a clean donor, native acceptance or Release.

## Subsequent Work

Design the g-generation VM extractor/interpreter from the downloaded normalized candidate, class and run-function AST. That is a separate implementation spec requiring its own tests and real acceptance; this spike alone must not be described as g support.
