# Native clearance HTTP design

## Intent

Make the native Rust session the primary way to solve and read a cleared page. Offer curl_cffi only as an optional business-side clearance client for existing curl workflows. No browser production fallback and no urllib clearance replay.

## Approved approach

1. Native-first: preserve the solved final `PageDocument` and expose a bounded native GET API using the same profile, cookie jar, route, and client semantics as the solve.
2. Optional curl: map a solved `Clearance` into an explicit curl_cffi client with a named profile mapping, same proxy route, scoped cookies, and a typed replay rejection. Never pretend an approximate impersonation is exact.
3. Evidence: use offline fake/local-server tests plus low-impact `nlzq.one` native and curl replay checks. Do not crawl or add concurrent target traffic.

## Non-goals

No curl-driven challenge solver, no browser fallback, no automatic retry after replay rejection, no universal profile compatibility claim, no PyPI/GitHub publication.

## Interfaces

- Native Python `Browser.get(url, clearance=..., options=...)` or the smallest equivalent binding that reuses native HTTP/cookie semantics. Returns status, final URL, headers/body through a safe response type; secrets stay out of repr.
- Python `CurlClearanceClient` in an optional module. Construction validates profile mapping, route, cookie domain/path/secure/expiry. `get()` returns a sanitized response and raises `ClearanceReplayRejected` when the challenge remains.
- Existing `AutoSolver` and native solve result remain compatible. Optional dependency is not imported unless the adapter is used.

## Verification

RED-GREEN tests for native request/session reuse, cookie scoping, profile mismatch, proxy/direct routing, optional dependency absence, replay rejection, and no browser imports. Rebuild the unified wheel and run the real native flow. Run at most three serial curl attempts on nlzq.one with intervals; record only statuses, markers, profile mapping and secret-free metadata.
