"""Signed ProfileBundles and native-only in-process hot swapping."""

from .manager import BundleHandle, NativeHandleFactory, ProfileBundleManager
from .manifest import (
    BundleError,
    IncompatibleBundleError,
    InvalidBundleSignatureError,
    ProfileBundleManifest,
    canonical_json,
)
from .signing import sign_bundle, verify_bundle

__all__ = [
    "BundleError",
    "BundleHandle",
    "IncompatibleBundleError",
    "InvalidBundleSignatureError",
    "NativeHandleFactory",
    "ProfileBundleManager",
    "ProfileBundleManifest",
    "canonical_json",
    "sign_bundle",
    "verify_bundle",
]
