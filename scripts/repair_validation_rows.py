#!/usr/bin/env python3
"""Remove measurement rows a zero-measurement run fabricated.

The 2026-12-11 live run selected 43 URLs, measured none (Docker was down), and
still wrote one ``unreachable`` row per candidate.  Those rows are not
measurements: the tool never ran.  This helper deletes exactly those rows and
nothing else.

The rule is taken from the run's own report, not from a hard-coded date:

* the report must say ``counts.measured == 0`` (otherwise the run did measure
  something and this helper refuses to touch the artifact);
* a row is fabricated when its ``validated_at`` falls inside the run window,
  its state is ``unreachable``, its error is the tool-omission message, and it
  carries no explicit ``measurement_source`` provenance.

Rows a later fixed run tagged ``measurement_source="tool-omission"`` are left
alone: that tag is the honest form of the same fact and is a deliberate write.

Usage::

    py scripts/repair_validation_rows.py                 # dry run, prints counts
    py scripts/repair_validation_rows.py --apply         # rewrite the artifact
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

OMISSION_ERROR = "no response line from the validation tool"
DEFAULT_DIR = Path("service/recon_pipeline/pipelines/url_endpoint/output")


def _read_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(payload, dict):
            rows.append(payload)
    return rows


def repair(directory: Path, *, apply: bool) -> int:
    report_path = directory / "validation.json"
    artifact_path = directory / "url_validation.jsonl"
    if not report_path.is_file():
        print(f"refusing: {report_path} is missing (no run report to justify a repair)")
        return 2
    if not artifact_path.is_file():
        print(f"nothing to do: {artifact_path} does not exist")
        return 0

    report = json.loads(report_path.read_text(encoding="utf-8"))
    measured = int((report.get("counts") or {}).get("measured", -1))
    if measured != 0:
        print(
            f"refusing: {report_path} reports measured={measured}, so this run did "
            "measure and its rows are not fabrications"
        )
        return 2

    started = str(report.get("started_at", ""))
    finished = str(report.get("finished_at") or started)
    if not started:
        print(f"refusing: {report_path} has no started_at to bound the run")
        return 2

    rows = _read_jsonl(artifact_path)
    kept: list[dict] = []
    removed: list[dict] = []
    for row in rows:
        at = str(row.get("validated_at", ""))
        fabricated = (
            row.get("state") == "unreachable"
            and row.get("error") == OMISSION_ERROR
            and not row.get("measurement_source")
            and started <= at <= finished
        )
        (removed if fabricated else kept).append(row)

    print(f"run window: {started} .. {finished} (measured=0)")
    print(f"rows: {len(rows)} total, {len(removed)} fabricated, {len(kept)} kept")
    for row in removed[:5]:
        print(f"  - {row.get('url')} @ {row.get('validated_at')}")
    if len(removed) > 5:
        print(f"  ... and {len(removed) - 5} more")

    if not apply:
        print("dry run; pass --apply to rewrite the artifact")
        return 0
    if not removed:
        print("nothing to rewrite")
        return 0

    tmp = artifact_path.with_name(artifact_path.name + ".tmp")
    tmp.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in kept),
        encoding="utf-8",
        newline="\n",
    )
    tmp.replace(artifact_path)
    print(f"rewrote {artifact_path} with {len(kept)} row(s)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--dir",
        type=Path,
        default=DEFAULT_DIR,
        help=f"url_endpoint output directory (default: {DEFAULT_DIR})",
    )
    parser.add_argument("--apply", action="store_true", help="rewrite the artifact")
    args = parser.parse_args(argv)
    return repair(args.dir, apply=args.apply)


if __name__ == "__main__":
    sys.exit(main())
