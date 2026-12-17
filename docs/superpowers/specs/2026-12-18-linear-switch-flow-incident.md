# Linearized Switch Flow Incident

Date: 2026-12-18
Status: specified from one real milestone failure; not implemented

## Evidence boundary

- Commit `980b40a` passed the full GitHub CI matrix and independent Task 3 review.
- The single milestone native canary `50123954438` then failed with `UnsupportedError` at `payload_template`. No clearance or later VM stage is claimed.
- Offline AO3 handoff inspection found a deterministic flattened dispatcher: a static string's `charCodeAt(counter++)` selects integer switch cases inside `while (true)`.
- The dispatcher contains 27 execution entries. Payload creation is execution index 3 and the timer handoff is execution index 26, although the timer case precedes creation in source text.
- The existing backward graph uses lexical order for reaching definitions and writes. It therefore rejects the real flow even though the synthetic linear fixture is green.

This is a separate control-flow normalization incident, not a reason to resume global aliases or per-hypothesis canaries.

## Scope

Recognize only this deterministic dispatcher shape:

```text
while (true) {
  switch (STATIC_STRING.charCodeAt(counter++)) {
    case INTEGER: statements; continue;
    ...
  }
}
```

Compute execution ranks from the static string's UTF-16 code units and integer case labels. Preserve statement order inside each case. A recognized `continue` advances to the next rank; a `return` terminates that flow.

Apply those ranks to definitions, calls, creations and writes collected inside that dispatcher. Reaching definitions and creation-to-send write ordering must use execution rank within the dispatcher, not source position. Outside a recognized dispatcher, retain the existing lexical behavior.

## Requirements

1. Add a small normalization pass that maps an AST statement/call span to an execution rank within its dispatcher scope.
2. Require a static string, a simple incrementing counter, unique integer cases and complete case coverage. Unknown/dynamic dispatch remains unsupported.
3. Permit creation to occur later in source when its execution rank precedes the timer handoff.
4. Preserve mixed direct/transparent-helper writes, first-key-position/last-value semantics and challenge-option validation.
5. Keep independent dispatcher scopes separate; never compare ranks across unrelated functions or loops.
6. Preserve ordinary linear reaching definitions, callback/callsite binding, ambiguity and all Task 2 negative tests.
7. Do not alter the existing VM switch-handler decoder. This incident concerns orchestrator data-flow order only.
8. No global alias union, generic CFG evaluator, dynamic expression execution or arbitrary member encoder origin.

## Offline test contract

- A renamed synthetic fixture adapts the complete 24-field backward flow into a 27-case dispatcher with deliberately scrambled source order. Creation is late in source but execution index 3; timer is last. It must recover exactly one 24-field template in execution order.
- The first field reads the challenge option; the final two fields remain on the callback's second supplied parameter; the encoded local and boolean-configured envelope wrapper remain unchanged.
- Direct-send and inline-arrow regressions stay green.
- Dynamic dispatch strings/counters, duplicate or missing case labels, out-of-range execution and multiple independent dispatcher scopes reject safely without panic or cross-scope merging.
- A local overwritten value follows the reaching definition in execution order, not lexical order.
- No raw AO3/BuyTea source, names, challenge bodies, cookies or dynamic URLs enter Git.

## Gate

Write the comprehensive dispatcher fixture and negative matrix first, confirm behavioral RED on GitHub, then implement and run full CI plus independent review. Only after those gates may one new milestone canary run. No Stable/Release/PyPI promotion follows from this incident alone.
