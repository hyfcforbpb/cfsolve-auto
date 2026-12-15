"""Canonical request identity for solve requests.

``request_key`` returns a SHA256 hex digest over a canonical JSON encoding of
the request. Secret material (proxy credentials, full tokens, cookie values)
is never included in the key material. Solve URLs are validated at model
construction to reject userinfo, so the normalizer never has to handle it.
"""

from __future__ import annotations

import hashlib
import json
from urllib.parse import urlsplit, urlunsplit

from .models import SolveRequest


def _normalize_url(url: str) -> str:
    """Normalize URL by parsed components.

    - Lowercase scheme and hostname (case-insensitive per RFC 3986).
    - Drop default ports (http:80, https:443).
    - Drop fragment (not sent to origin, not part of solve identity).
    - Empty path becomes "/".
    - Userinfo is rejected upstream by ``SolveRequest.__post_init__``; we
      assert defensively here rather than silently corrupting it.
    """
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise ValueError("solve url must not contain userinfo")

    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port

    # Determine effective port: drop default ports.
    is_default_port = (scheme == "https" and port == 443) or (
        scheme == "http" and port == 80
    )
    effective_port = None if (port is None or is_default_port) else port

    # Rebuild authority from parsed components only — never touch raw netloc,
    # which could contain case-sensitive userinfo.
    is_ipv6 = ":" in host
    if is_ipv6:
        authority = f"[{host}]"
    else:
        authority = host
    if effective_port is not None:
        authority += f":{effective_port}"

    path = parts.path or "/"
    return urlunsplit((scheme, authority, path, parts.query, ""))


def _identity_payload(request: SolveRequest) -> dict:
    """Build the canonical dict used as hash input.

    Only non-secret, content-defining fields are included. ``policy`` is
    excluded because it controls execution, not identity. ``route.proxy_url``
    is excluded; only the derived ``route.public_id`` participates.
    """
    return {
        "operation": request.operation,
        "url": _normalize_url(request.url),
        "sitekey": request.sitekey,
        "action": request.action,
        "cdata": request.cdata,
        "page_source": request.page_source,
        "html": request.html,
        "referrer_policy": request.referrer_policy,
        "profile_content_hash": request.profile_content_hash,
        "route_id": request.route.public_id,
        "user_agent": request.user_agent,
    }


def request_key(request: SolveRequest) -> str:
    """Return the SHA256 hex digest of the canonical request encoding."""
    payload = _identity_payload(request)
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()
