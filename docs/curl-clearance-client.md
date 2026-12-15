# Optional curl_cffi clearance client

The native session remains the primary way to solve and read a cleared page.
`CurlClearanceClient` is a separate, optional business-side adapter for code
that already uses curl_cffi. It does **not** solve a challenge, retry a rejected
replay, follow redirects, or start a browser.

## Install and use

```console
python -m pip install "cfsolve-auto[curl]"
```

```python
from cfsolve_auto.curl_client import CurlClearanceClient
from cfsolve_auto.errors import ClearanceReplayRejected
from cfsolve_auto.models import RouteIdentity

# `clearance` is a previously solved Clearance, not a token or page source.
with CurlClearanceClient(
    clearance,
    profile="safari-26-ios",
    route=RouteIdentity.direct(),       # or RouteIdentity.proxy(exact_proxy)
    allow_approximate=True,             # required for the mappings below
    # origin="https://example.com/",    # required for host-only cookies
) as client:
    try:
        response = client.get("https://example.com/protected", timeout=30)
    except ClearanceReplayRejected as exc:
        # exc.status_code and exc.url are sanitized; do not automatically retry.
        raise
    body = response.content
```

The constructor accepts a `Clearance`, a named native `profile`, an optional
`RouteIdentity`, `allow_approximate=False`, optional `origin`, and an optional
`clock` (mainly useful for deterministic expiry tests). `get()` accepts a URL
and finite positive timeout. `close()` and the context manager release the
owned curl session. Construction failures also close a partially initialized
session.

The synchronous Session is confined to one thread and one request at a time.
Do not share a client across threads, run concurrent `get()` calls, or call it
directly on an asyncio event-loop thread. Applications needing async behavior
must provide a dedicated single-thread executor, construct/use/close the client
on that same thread, and serialize all operations; no executor is bundled.

## Profile fidelity

| Native profile | curl_cffi `impersonate` | Fidelity |
| --- | --- | --- |
| `safari-26-ios` | `safari260_ios` | **Approximate** |
| `chrome-149-linux` | `chrome150` | **Approximate** |

These are explicitly named compatibility mappings, not claims of identical TLS,
HTTP/2, header-order, JavaScript, or browser behavior. Approximate mappings are
rejected unless `allow_approximate=True`. Every `CurlResponse` includes a
`ProfileMapping(native, curl_cffi, exact, approximate)` marker. Unknown profile
names and custom profile paths are rejected rather than passed through.

The integration lead's separate curl_cffi 0.17.1 check reported that
`safari260_ios`, the native User-Agent, `cf_clearance`, and the same direct
route returned HTTP 200 with a normal page on the authorized test target. This
single observation is not universal compatibility evidence. No external target
was accessed by this adapter task.

## Route and cookie rules

- Direct routes disable environment proxy inheritance and explicitly use no
  HTTP or HTTPS proxy.
- Explicit proxy routes use the exact same proxy URL for HTTP and HTTPS.
  Proxy credentials remain unsupported in `RouteIdentity` URLs.
- Named/system routes are rejected: their name does not establish the actual
  egress route. Resolve them to an explicit direct/proxy route first.
- Domain cookies match their exact domain and dot-boundary subdomains, never
  suffix lookalikes. Leading-domain dots are normalized.
- Host-only cookies require `origin` and match only that host.
- Cookie paths use RFC path boundaries, Secure cookies require HTTPS, and
  expired cookies are excluded both at construction and on every request.
- Only cookies matching the requested URL are placed in a fresh per-request
  curl_cffi `Cookies` jar with domain/path preserved. The long-lived Session jar
  stays empty, avoiding duplicate cookies and expired-cookie revival.
- `discard_cookies=True` prevents response `Set-Cookie` values from polluting
  later requests. Redirects are disabled, so a redirect cannot carry clearance
  to another origin.

## Returned and rejected data

`CurlResponse` contains `status_code`, an origin-only `url`
(`scheme://host[:port]`), non-sensitive
lowercase header pairs, `content`, and `profile_mapping`. It does not retain the
raw curl response, cookie jar, `Set-Cookie`, `Cookie`, authorization, or proxy
authentication headers. Body content is excluded from `repr` because it can be
sensitive; callers remain responsible for protecting content they read.

A recognized remaining Cloudflare challenge raises `ClearanceReplayRejected`
with only a status code and sanitized URL. Detection is deliberately limited to
challenge markers on relevant HTTP 401/403/429/503 HTML/Cloudflare responses;
ordinary application 403 responses are returned. This is not a general proof
that every non-exception response is cleared. curl_cffi transport failures are
converted to `NetworkError("clearance replay network request failed")` without
retaining the original exception, raw request, response, URL, or cookie details.

## Integration and verification

- `cfsolve_auto` and `cfsolve_auto.curl_client` import without curl_cffi.
  Only constructing the client imports the optional dependency.
- Keep this adapter outside `AutoSolver`; do not turn replay rejection into a
  solver retry loop.
- Tests use a fake curl session plus a real curl_cffi loopback-only HTTP server;
  they never access external sites. They cover Python 3.10/3.12, lazy imports,
  profile fidelity, direct/proxy routes, fresh scoped jars, response-cookie
  isolation, sanitized responses/network errors, one-shot rejection, and
  resource cleanup.
- Both the root package and the unified native wheel declare the `curl` extra.
  Wheel build/install verification is recorded separately in `docs/STATUS.md`;
  metadata alone is not presented as a completed installation test.
