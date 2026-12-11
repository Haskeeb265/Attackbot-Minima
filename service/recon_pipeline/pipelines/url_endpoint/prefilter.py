"""Which hosts are worth an HTTP fetch, decided from our own measurements.

The ``jscrawl`` and ``forms`` stages spend real requests on candidate URLs the
passive union produced — and the passive union is full of hosts that stopped
answering years ago.  The 2026-12-11 live run made the cost concrete: 1 429 page
candidates produced 22 fetches and 1 407 failures, 421 seconds of waiting on
hosts the validation stage had *already measured as unreachable*.

The fix is not a new heuristic.  The validation stage's artifact is a table of
what answered, per URL; joining a fetch candidate to it by host answers the only
question the fetch needs: has anything on this host answered us?  Rules:

* **answered, any status** — a host that returned 403 or 500 is up.  The fetch
  may still fail, but the attempt is not known-pointless.
* **dead / unreachable** — measured and silent: skip, and count the skip.
* **no measurement for the host** — not skipped.  Absence of evidence is not
  evidence of absence; a URL the validation stage never selected may be on a host
  that is perfectly alive.
* **no validation artifact at all** — the stage has not run, so there is no basis
  for a filter.  The crawler behaves exactly as before, and the report says
  ``prefilter: no-validation-artifact`` so nobody mistakes that for a filtered run.

Per-host caps live in the crawlers themselves (they count attempts, which the
artifact cannot tell us); this module only answers host eligibility.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

#: How the filter was decided, recorded in each stage's report.
SOURCE_VALIDATION = "validation"
SOURCE_NONE = "no-validation-artifact"


@dataclass
class HostEligibility:
    """The hosts a fetch may target, and why the set was chosen."""

    source: str = SOURCE_NONE
    alive: frozenset[str] = field(default_factory=frozenset)
    #: Hosts measured and silent.  Recorded so a report can name what was skipped.
    silent: frozenset[str] = field(default_factory=frozenset)

    @property
    def filtering(self) -> bool:
        return self.source == SOURCE_VALIDATION

    def allows(self, host: str) -> bool:
        """True when a fetch to *host* could plausibly work."""
        if not self.filtering:
            return True
        normalised = (host or "").lower()
        if normalised in self.alive:
            return True
        # A host we never measured is allowed: the filter only removes what we
        # measured as silent.  It never turns "not measured" into "not worth it".
        return normalised not in self.silent

    def as_callable(self) -> Callable[[str], bool] | None:
        return self.allows if self.filtering else None


def from_validations(rows: Iterable[dict]) -> HostEligibility:
    """Build the filter from ``url_validation.jsonl``-shaped rows."""
    alive: set[str] = set()
    silent: set[str] = set()
    measured = 0
    for row in rows:
        url = str(row.get("url", ""))
        host = _host_of(url)
        if not host:
            continue
        measured += 1
        state = str(row.get("state", ""))
        if state in {"dead", "unreachable"}:
            silent.add(host)
        else:
            alive.add(host)
    if not measured:
        return HostEligibility(source=SOURCE_NONE)
    # A host with one answered URL is allowed even if another URL on it was
    # unreachable; answered wins, because it proves the server speaks.
    return HostEligibility(
        source=SOURCE_VALIDATION,
        alive=frozenset(alive),
        silent=frozenset(silent - alive),
    )


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


__all__ = [
    "SOURCE_NONE",
    "SOURCE_VALIDATION",
    "HostEligibility",
    "from_validations",
    "now_iso",
]
