"""Ed25519 signing and verification over canonical ProfileBundle JSON."""

from __future__ import annotations

import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .manifest import InvalidBundleSignatureError, ProfileBundleManifest


def _signature_bytes(signature: str | bytes) -> bytes:
    if isinstance(signature, bytes):
        return signature
    try:
        return base64.b64decode(signature.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise InvalidBundleSignatureError("signature is not valid base64") from exc


def sign_bundle(
    manifest: ProfileBundleManifest,
    private_key: Ed25519PrivateKey,
) -> str:
    """Sign the complete canonical manifest and return base64 signature text."""
    signature = private_key.sign(manifest.signing_json().encode("utf-8"))
    return base64.b64encode(signature).decode("ascii")


def verify_bundle(
    manifest: ProfileBundleManifest,
    signature: str | bytes,
    public_key: Ed25519PublicKey,
) -> bool:
    """Verify a signature, raising on every invalid or malformed signature."""
    try:
        public_key.verify(
            _signature_bytes(signature),
            manifest.signing_json().encode("utf-8"),
        )
    except InvalidSignature as exc:
        raise InvalidBundleSignatureError("ProfileBundle signature is invalid") from exc
    return True
