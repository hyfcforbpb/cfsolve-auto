# Upstream Feature Coverage

Current source is based on `chris124567/cfsolve` and the imported Python binding, but **does not claim every upstream feature is fully supported or better**.

| Area | Current status |
|---|---|
| Rust Browser solve/solve_turnstile/clear/clear_fetched | Covered; native `get_cleared` and source-aware `clear_fetched_with_cookie_sources` added; bare `set_cookies` is final-response-only |
| Turnstile navigate/html/blank and Widget fields | Covered; official and BuyTea Turnstile success recorded, stability not universal |
| Challenge Page/precursor/chained clearance | Code covered; real acceptance varies by target |
| Safari built-in Profile | Available and tested on recorded targets |
| Chrome built-in Profile | **Unavailable**: stale answers fail closed; real recapture required |
| CaptureProxy/generate_profile | Offline generation and candidate/release pipeline verified; live Chrome acceptance still target-dependent, full online capture/validate/promote lifecycle not run |
| HTTP/HTTPS/SOCKS5/SOCKS5H proxy options | Native interface retained; full online matrix not verified |
| Sink/trusted_root | Native binding retained; raw sink now explicit opt-in |
| `import cfsolve` compatibility | **Not included** in unified wheel; supported namespace is `cfsolve_auto_native` |
| High-level `AutoSolver` | Adds cache/singleflight/scheduling; not a drop-in replacement for every native API |
| Python type declarations | Main native API, CaptureProxy/generate_profile, GetResponse and UA declared |
| Cross-platform distribution | Windows verified locally; Linux runtime and macOS build/run not verified |
| Cloudflare JSD | **Partial, target/profile-specific**: native JSD-only oneshot, dynamic main.js analysis and same-client clearance verification are implemented; real BuyTea `/` passed with the packaged Edge158/Windows clean-frame Profile. Other JSD builds, API/periodic modes and matching non-headless Profiles remain unverified; mixed JSD+Turnstile stays on the Turnstile path |
| Independent Edge158/Windows JSD Profile | **Experimental target-specific** `edge-158-windows`; its real JSD homepage solve passed, but its Turnstile/interaction solve is still rejected. Clean-frame data is explicitly headless Edge with `webdriver=true`, not a non-headless Chrome/Edge identity. It is not a restored `chrome-149-linux` or a universal Chrome Profile |

The project is better in specific areas—native session reuse, bounded orchestration, optional curl replay, signed bundle primitives and fail-closed capture—not universally better across all upstream functionality.
