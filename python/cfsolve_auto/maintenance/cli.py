"""Deterministic maintenance CLI.

Operates purely on local fixture files. Never invokes any external runtime,
never performs network I/O, and never claims live recovery. Output is JSON on
stdout and contains only allowlisted, non-secret fields.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cfsolve_auto.maintenance.classifier import classify
from cfsolve_auto.maintenance.models import Incident
from cfsolve_auto.maintenance.store import IncidentStore


class _FixtureError(ValueError):
    """A fixture error whose message is safe to show to the operator."""


def _load_fixture(path: str) -> Incident:
    fixture_path = Path(path)
    try:
        if not fixture_path.is_file():
            raise _FixtureError("fixture must be an existing local JSON file")
        data = json.loads(fixture_path.read_text(encoding="utf-8"))
    except _FixtureError:
        raise
    except OSError:
        raise _FixtureError("fixture must be an existing local JSON file") from None
    return Incident.from_dict(data)


def _emit(payload: dict) -> None:
    json.dump(payload, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


def _cmd_reproduce(args: argparse.Namespace) -> int:
    incident = _load_fixture(args.fixture)
    if args.store:
        store = IncidentStore(args.store)
        store.add(incident)
    _emit({"incident": incident.to_dict()})
    return 0


def _cmd_classify(args: argparse.Namespace) -> int:
    incident = _load_fixture(args.fixture)
    result = classify(incident)
    if args.store:
        store = IncidentStore(args.store)
        store.add(incident)
        for candidate in result.candidates:
            store.add_candidate(candidate)
    _emit(result.to_dict())
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    store = IncidentStore(args.store)
    if args.current_base_sha:
        store.expire_stale_candidates(args.current_base_sha)
    incidents = [inc.to_dict() for inc in store.all()]
    candidates = [
        c.to_dict()
        for inc in store.all()
        for c in store.candidates_for(inc.id)
    ]
    _emit({"incidents": incidents, "candidates": candidates})
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cfsolve_auto.maintenance",
        description="Deterministic local maintenance pipeline (no live claims).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_reproduce = sub.add_parser("reproduce", help="Ingest a fixture into the store.")
    p_reproduce.add_argument("--fixture", required=True)
    p_reproduce.add_argument("--store", default=None)
    p_reproduce.set_defaults(func=_cmd_reproduce)

    p_classify = sub.add_parser("classify", help="Classify a fixture incident.")
    p_classify.add_argument("--fixture", required=True)
    p_classify.add_argument("--store", default=None)
    p_classify.set_defaults(func=_cmd_classify)

    p_export = sub.add_parser("export", help="Export the store as JSON.")
    p_export.add_argument("--store", required=True)
    p_export.add_argument("--current-base-sha", default=None)
    p_export.set_defaults(func=_cmd_export)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except _FixtureError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
