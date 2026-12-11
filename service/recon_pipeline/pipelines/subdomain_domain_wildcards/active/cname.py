"""Observe CNAME targets with ``dnspython`` — no image, no new dependency.

Why this exists: the cloud pipeline's most actionable finding is a dangling
CNAME — a host whose DNS names a bucket that does not exist.  It can only see one
if something records the *CNAME target*, and the run's ``records.jsonl`` did not
carry a single ``cname`` row even though ``dnsx`` is asked for ``-cname``.  The
record enrichment runs inside the names image, so when the image is missing there
are no records at all, and a whole finding class silently disappears.

This module asks the one question the takeover detector needs, cheaply and
outside Docker: for each host, resolve its CNAME through the already-validated
resolver pool.  Every answer is written; every failure is written with its error
code, because "no CNAME" and "we could not ask" are different facts and the
counts must show which one a run produced.

It is deliberately *observation only*: nothing here decides that a target is
dangling (that is the cloud pipeline's probe) and nothing follows a chain.  One
hop, recorded, is what makes ``cname_points_to`` reachable at all.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .resolvers import QueryOutcome, dnspython_query

log = logging.getLogger("active.cname")

#: The artifact: one row per host asked, observed or failed.
OUTPUT_FILE = "cname_records.jsonl"

#: Hosts asked per run.  A CNAME chain is at most useful on the hosts we already
#: know about, and an unbounded pass would turn a cheap check into a DNS flood.
MAX_HOSTS = 2_000

#: Concurrent questions.  DNS is the constraint here, not the CPU: keep it polite.
WORKERS = 8

Query = Callable[..., QueryOutcome]


@dataclass
class CnameObservation:
    """One host's CNAME answer (or the reason there is none)."""

    host: str
    cname: str = ""
    resolver: str = ""
    error: str = ""
    observed_at: str = ""

    @property
    def observed(self) -> bool:
        return bool(self.cname)

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "host": self.host,
            "state": "observed" if self.observed else "unanswered",
            "resolver": self.resolver,
            "observed_at": self.observed_at,
        }
        if self.cname:
            payload["cname"] = self.cname
        if self.error:
            payload["error"] = self.error
        return payload


@dataclass
class CnameResult:
    """What one observation pass produced, in the report's vocabulary."""

    hosts: int = 0
    observed: int = 0
    unanswered: int = 0
    skipped_known: int = 0
    seconds: float = 0.0
    ok: bool = True
    error: str = ""
    rows: list[CnameObservation] = field(default_factory=list)
    output: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "hosts": self.hosts,
            "observed": self.observed,
            "unanswered": self.unanswered,
            "skipped_known": self.skipped_known,
            "seconds": round(self.seconds, 2),
            **(({"error": self.error} if self.error else {})),
            **(({"output": self.output} if self.output else {})),
        }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def observe(
    hosts: Iterable[str],
    *,
    output_dir: Path | str,
    resolvers: Iterable[str],
    known: Iterable[str] = (),
    timeout: float = 5.0,
    workers: int = WORKERS,
    max_hosts: int = MAX_HOSTS,
    query: Query | None = None,
) -> CnameResult:
    """Ask each host for its CNAME and write ``cname_records.jsonl``.

    ``known`` is the set of hosts whose CNAME the record enrichment already
    observed: re-asking would spend a query for an answer we hold, so they are
    counted as ``skipped_known`` rather than silently dropped.
    """
    ask = query or dnspython_query
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / OUTPUT_FILE

    known_set = {str(host).strip().lower().rstrip(".") for host in known if str(host).strip()}
    pool = [str(item).strip() for item in resolvers if str(item).strip()]
    wanted: list[str] = []
    skipped_known = 0
    for host in dict.fromkeys(str(item).strip().lower().rstrip(".") for item in hosts):
        if not host:
            continue
        if host in known_set:
            skipped_known += 1
            continue
        wanted.append(host)
    truncated = max(0, len(wanted) - max_hosts)
    wanted = wanted[:max_hosts]

    result = CnameResult(hosts=len(wanted), skipped_known=skipped_known)
    if not wanted:
        result.output = _write(path, result.rows)
        return result
    if not pool:
        result.ok = False
        result.error = "no validated resolver to ask"
        result.output = _write(path, result.rows)
        return result

    started = time.monotonic()

    def ask_one(index: int) -> CnameObservation:
        host = wanted[index]
        address = pool[index % len(pool)]
        outcome = ask(address, host, "CNAME", timeout=timeout)
        cname = next(iter(sorted(outcome.answers)), "").rstrip(".").lower()
        return CnameObservation(
            host=host,
            cname=cname,
            resolver=address,
            error="" if cname else (outcome.error or "noanswer"),
            observed_at=_now(),
        )

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool_executor:
        result.rows = list(pool_executor.map(ask_one, range(len(wanted))))

    result.observed = sum(1 for row in result.rows if row.observed)
    result.unanswered = len(result.rows) - result.observed
    result.seconds = time.monotonic() - started
    if truncated:
        result.ok = False
        result.error = f"{truncated} host(s) not asked (cap {max_hosts})"
    result.output = _write(path, result.rows)
    log.info(
        "cname: %d observed, %d unanswered in %.1fs",
        result.observed,
        result.unanswered,
        result.seconds,
    )
    return result


def _write(path: Path, rows: list[CnameObservation]) -> str:
    body = "".join(json.dumps(row.to_dict(), sort_keys=True) + "\n" for row in rows)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(body, encoding="utf-8", newline="\n")
    tmp.replace(path)
    return path.as_posix()


__all__ = [
    "CnameObservation",
    "CnameResult",
    "MAX_HOSTS",
    "OUTPUT_FILE",
    "WORKERS",
    "observe",
]
