"""Entry point for ``python -m cfsolve_auto.maintenance``."""

from __future__ import annotations

import sys

from cfsolve_auto.maintenance.cli import main

if __name__ == "__main__":
    sys.exit(main())
