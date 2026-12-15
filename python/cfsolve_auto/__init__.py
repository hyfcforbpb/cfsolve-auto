"""cfsolve-auto: lightweight native Cloudflare solving with an automated
GitHub-maintained learning, verification, and release pipeline.

This package contains only pure-Python orchestration. All browser interaction
is owned by the native Rust engine; production code here must never import or
start a browser.
"""

from __future__ import annotations

from .solver import AutoSolver

__version__ = "0.1.0"

__all__ = ["AutoSolver", "__version__"]
