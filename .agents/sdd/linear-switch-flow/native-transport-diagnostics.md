# Native Transport Diagnostics Implementation

## Summary

Implemented bounded native transport diagnostics to classify `NetworkError` failures into fixed, secret-safe categories. This addresses the issue where Interstitial runs were failing with `NetworkError/unclassified` before reaching the VM, with no `install_shapes` emitted.

## Changes Made

### 1. Rust Error Classification (`src/error.rs`)

Added `TransportErrorKind` enum with fixed categories:
- `dns` - DNS resolution failed
- `connect` - TCP connection failed
- `tls` - TLS handshake or certificate validation failed
- `timeout` - Request or connection timed out
- `body` - Request or response body error
- `decode` - Response body decoding failed
- `certificate` - Certificate-related error (subset of TLS)
- `proxy` - Proxy connection or authentication failed
- `other` - Other transport error not covered above

The `Error::Network` variant now carries the classified `kind` alongside the error chain:

```rust
Network {
    kind: TransportErrorKind,
    error: anyhow::Error,
}
```

Classification logic inspects the wreq error chain using:
- `wreq::Error::is_timeout()` - checks for `TimedOut`, `wreq_proto::Error::is_timeout()`, and `io::ErrorKind::TimedOut`
- `wreq::Error::is_dns()` - checks for `DnsError` in chain
- `wreq::Error::is_proxy_connect()` - checks for proxy connect errors
- `wreq::Error::is_connect()` - checks for connect errors
- `wreq::Error::is_tls()` - checks for TLS errors (with certificate sub-classification)
- `wreq::Error::is_body()` - checks for body errors
- `wreq::Error::is_decode()` - checks for decode errors

### 2. Python Bindings (`bindings/python/src/errors.rs`)

`NetworkError` now exposes `transport_error_kind` as a string attribute:

```rust
cfsolve::Error::Network { kind, .. } => {
    let err = NetworkError::new_err(format!("{:#}", anyhow::Error::new(error)));
    let _ = err.value(py).setattr("transport_error_kind", kind.as_str());
    err
}
```

### 3. Python Type Stubs (`bindings/python/python/cfsolve/_native.pyi`)

Updated `NetworkError` stub:

```python
class NetworkError(CfSolveError):
    transport_error_kind: str
```

### 4. Diagnostic Tools

Updated both `native_route_matrix.py` and `native_buytea_canary.py` to extract and emit `transport_error_kind`:

```python
transport_kind = getattr(exc, "transport_error_kind", None)
if transport_kind is not None and isinstance(transport_kind, str):
    allowed = {"dns", "connect", "tls", "timeout", "body", "decode", "certificate", "proxy", "other"}
    if transport_kind in allowed:
        result["transport_error_kind"] = transport_kind
```

### 5. Tests (`tests/profile_lab/test_native_route_matrix.py`)

Added `TestTransportErrorDiagnostics` class with tests:
- `test_transport_error_kind_emitted` - verifies all 9 categories are emitted
- `test_transport_error_kind_not_emitted_for_other_errors` - ensures non-NetworkError exceptions don't have the field
- `test_transport_error_kind_secret_safe` - verifies no raw URLs/secrets leak

All 22 tests pass.

## Security Properties

- **Secret-safe**: Only fixed enum strings are emitted; no raw URLs, cookies, tokens, or bodies
- **Bounded**: Single category string per error, no unbounded error text
- **Allowlisted**: Only the 9 predefined categories are accepted

## Exact Cause Analysis

Without a built native module, I cannot run the actual Interstitial diagnostic. However, based on the code inspection:

The `NetworkError/unclassified` issue occurs because:
1. The native transport fails before reaching the VM (no `install_shapes`)
2. The error is classified as `NetworkError` but `error_stage()` returns "unclassified" because the error message doesn't match any `ERROR_STAGES` markers
3. The underlying transport error kind (DNS, connect, TLS, timeout, etc.) was not being extracted

With this implementation, the next Interstitial run will emit `transport_error_kind` revealing the exact transport failure category.

## Next Code Boundary

The diagnostic is now ready. To get the exact category for the Interstitial failure:

1. Build the native module with Rust toolchain
2. Run: `python -m tools.profile_lab.native_route_matrix --execute --route interstitial --timeout 120`
3. The output will include `transport_error_kind` with one of: dns/connect/tls/timeout/body/decode/certificate/proxy/other

## Files Modified

- `src/error.rs` - Added TransportErrorKind and classification
- `bindings/python/src/errors.rs` - Expose transport_error_kind on NetworkError
- `bindings/python/python/cfsolve/_native.pyi` - Updated type stub
- `tools/profile_lab/native_route_matrix.py` - Extract transport_error_kind
- `tools/profile_lab/native_buytea_canary.py` - Extract transport_error_kind
- `tests/profile_lab/test_native_route_matrix.py` - Added transport diagnostics tests
