# Independent Native Recovery Architecture Design

**Date:** 2026-12-17
**Status:** Approved for implementation under the user's explicit "先修吧" direction.

## Intent

Build a project whose recovery does not depend on waiting for an upstream fix. The repository owns
its native core, evidence model, candidate pipeline and rollback decisions. Upstream remains optional
reference material, never a required recovery service or production dependency.

Stable does not mean every Cloudflare change is repaired immediately. It means an unresolved change
leaves the last accepted native artifact running, returns an honest unsupported result and produces a
bounded recovery incident instead of an endless online patch loop.

## Goals

- Production remains lightweight, native and browser-free.
- Recover from local evidence and owned code, without requiring upstream intervention.
- Separate Profile drift, upstream-reference sync and core evolution into explicit recovery lanes.
- Generate candidates automatically while keeping Stable promotion conservative and explicit.
- Build once, test the same artifact digest and promote that exact digest.
- Make unresolved core research bounded, reviewable and reversible.

## Non-goals and anti-goals

- No universal Cloudflare compatibility claim.
- No production Chromium, Playwright, Selenium or browser fallback.
- No online canary after every structural hypothesis or small edit.
- No global alias/field-count heuristic accepted as protocol proof.
- No raw cookies, tokens, challenge bodies, private captures, scripts or secrets in Git/artifacts.
- No automatic Stable/Release/PyPI promotion from CI, a single canary or a partial extraction.

## Recovery lanes

### Target/network

Change no solver semantics. Compare route, target behavior, rate limiting and expected challenge type.

### Profile drift

GitHub maintenance browsers recapture answers. Require complete capture, unknown-probe rejection,
paired same-target/route/core A/B checks, fresh negative controls and multiple accepted rounds before
a Profile candidate advances. Production remains native.

### Upstream reference sync

An upstream change is only a candidate source. Cherry-pick one variable, retain local behavior and run
the same acceptance pipeline. Recovery never waits for this lane.

### Core evolution

Use one incident worktree and one structural hypothesis at a time. Convert real evidence into a
sanitized offline fixture, implement a coherent candidate, run full CI and independent review, then
use a bounded online acceptance run. A failed research timebox records `RESEARCH_BLOCKED` and leaves
Stable untouched.

## Incident and candidate state machine

```text
OBSERVED
  -> CLASSIFIED
  -> EVIDENCE_COMPLETE
  -> CANDIDATE
  -> OFFLINE_VERIFIED
  -> ONLINE_VERIFIED
  -> CANARY
  -> STABLE (explicit approval)

Any candidate -> REJECTED
Core research timeout -> RESEARCH_BLOCKED
Stable health regression -> PREVIOUS_STABLE
```

Every transition records exact base SHA, candidate SHA, artifact digest, evidence hashes and the
acceptance oracle. A skipped job is not success. A new base invalidates stale acceptance.

## Evidence and online budgets

- Diagnostics use allowlisted categories and fixed integer counts, never raw names or source text.
- One incident starts with one comprehensive offline fixture, not a series of online guesses.
- Full CI and review are mandatory before a milestone canary.
- Each incident has a small explicit online-attempt budget and cooldown; no unlimited retries.
- A single successful response is a clue, not promotion evidence. Acceptance requires the configured
  positive and negative oracles, route checks and the normal-page result.

## Stable health and rollback

Candidate and Stable remain separate. Health checks use accepted challenge outcomes, latency, route
identity and fresh negative controls. Regression restores `previous_stable`; failed candidates never
downgrade the current Stable artifact.

## Current core incident: g-generation payload

The forward-alias experiment is rejected. It added substantial production complexity but produced no
eligible template. Reset to `fe3061f`, preserving Tasks 1–3, binary envelopes and safe canary
diagnostics, and archive the experiment only under `.agents/`.

The replacement is a demand-driven backward slice:

```text
send -> encoded definition -> encoder payload -> callback/callsite -> object creation -> writes
```

Trace only values proven to reach `send`. Do not union every parameter or treat every member call as
an encoder. Preserve object-literal templates, `Field`, `FactoryId` structural identity, exact callback
positions and unique-candidate behavior. Multiple complete origins remain ambiguous.

## Acceptance

1. The experimental forward-alias implementation is removed and the known-safe base is restored.
2. A comprehensive offline fixture and negative matrix prove the backward slice before online use.
3. Full GitHub CI and independent review pass on the exact candidate SHA.
4. One authorized BuyTea native canary either yields clearance plus normal `get_cleared`, or records
   the next exact structural boundary. Partial payload/VM progress is not clearance.
5. Stable promotion and release remain outside this design until real acceptance and explicit approval.
