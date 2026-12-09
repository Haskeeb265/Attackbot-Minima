"""Per-run source manifest for the passive URL stage.

The stage already tolerates per-source failure correctly -- it just doesn't
*report* it anywhere visible.  Four out of four sources failing or skipping
should be a visible, named pipeline error, not a silently empty urls.txt that
propagates three stages downstream before anyone notices.

Usage from pipeline.py:

    from .source_manifest import SourceManifest, PassiveStageFailure

    manifest = SourceManifest(target=apex)
    manifest.add(result)   # for each SourceResult from run_all
    manifest.write(output_dir / "source_manifest.json")

    if manifest.all_failed():
        raise PassiveStageFailure(manifest.summary())
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class PassiveStageFailure(Exception):
    """Raised when every passive source failed or was skipped -- i.e. the
    stage produced a technically-valid but empty urls.txt.  This stops the
    pipeline rather than letting graph_normalize silently write an empty
    graph_state.json three stages later."""


@dataclass
class SourceManifest:
    target: str
    started_at: float = field(default_factory=time.time)
    entries: list[dict[str, Any]] = field(default_factory=list)

    def add(self, source: str, status: str, url_count: int, error: str | None = None) -> None:
        """Record one source's outcome."""
        self.entries.append(
            {
                "source": source,
                "status": status,
                "url_count": url_count,
                "error": error,
            }
        )

    def all_failed(self) -> bool:
        return bool(self.entries) and all(
            e["status"] in ("failed", "skipped") for e in self.entries
        )

    def degraded(self) -> bool:
        ok_count = sum(1 for e in self.entries if e["status"] in ("ok", "partial"))
        return 0 < ok_count < len(self.entries)

    def total_urls(self) -> int:
        return sum(e["url_count"] for e in self.entries)

    def summary(self) -> str:
        lines = [f"Passive source manifest for {self.target}:"]
        for e in self.entries:
            lines.append(
                f"  - {e['source']}: {e['status']} ({e['url_count']} urls)"
                + (f" -- {e['error']}" if e["error"] else "")
            )
        lines.append(f"  total: {self.total_urls()} urls from {len(self.entries)} sources")
        return "\n".join(lines)

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": time.time(),
            "entries": self.entries,
            "total_urls": self.total_urls(),
            "all_failed": self.all_failed(),
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8", newline="\n")
