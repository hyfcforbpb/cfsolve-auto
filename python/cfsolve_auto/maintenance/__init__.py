"""Deterministic local maintenance pipeline for cfsolve-auto.

This package processes incident fixtures into classified candidates without
invoking a browser or claiming any live recovery. It is the evidence pipeline
later invoked by GitHub maintenance workflows.
"""

from __future__ import annotations
