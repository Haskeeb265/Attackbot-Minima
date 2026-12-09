"""P0-3 (R1): every artifact is partitioned by target.

Reference drop-in for the pipeline I/O layer
(``platform/`` artifact helpers + the read/write sites listed below).

Problem being fixed (gap analysis R1):
  Every pipeline writes into one fixed ``output/`` per pipeline.
  ``url_endpoint/validate.py:862`` loads ALL previous validation records from
  a single ``url_validation.jsonl``, merges them (lines 747-760) and rewrites
  (line 934), with no target key. ``graph_normalize`` then reads that file
  wholesale. Measured consequence: the qbsco.net graph contained
  www.a5s.hackerone-ext-content.com, autoauctionsjacksonville.com,
  evcgroup.com, topsindia.com, 2 054 network nodes from an ASN run, and
  url_validation.jsonl held try.discourse.org parameters. A qbsco engagement
  was scored and budgeted against other people's surface.

Contract implemented here:
  * Artifact paths are namespaced per target:
    ``<root>/<pipeline>/<target-slug>/<name>``.
  * Every record carries a ``target`` field; readers FILTER and count what
    they refused (loud skips, not silent merges).
  * Cross-target merges raise instead of quietly blending engagements.
  * ``registrable_domain`` normalizes ``www.`` and public-suffix shapes so
    ``www.hackerone.com`` and ``hackerone.com`` are the same target (this
    also closes the R6 footgun where 97% of a target's history was written
    to foreign.txt).
  * A one-time splitter migrates the existing shared ``url_validation.jsonl``
    into per-target files without losing records.

Integration points in the real tree (from the gap analysis):
  * url_endpoint/validate.py:747-760, 862, 934  -> use read_jsonl/append_jsonl
  * graph_normalize/sources.py                 -> read_jsonl(target=...)
  * every pipeline's output path helper         -> artifact_path(...)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

# ---------------------------------------------------------------------------
# Target identity
# ---------------------------------------------------------------------------

# Minimal offline public-suffix table for the common multi-label suffixes.
# Stopgap: swap for ``tldextract``/``publicsuffixlist`` (offline snapshot)
# when adding the dependency is acceptable; the function below is the only
# thing to change.
MULTI_LABEL_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "net.nz", "org.nz", "ac.nz",
        "com.br", "net.br", "org.br", "gov.br",
        "com.cn", "net.cn", "org.cn", "gov.cn",
        "com.tw", "com.hk", "com.sg", "com.my",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.mx", "com.ar", "com.co", "com.pe", "com.ve",
        "co.in", "net.in", "org.in", "co.za", "com.tr",
        "com.pl", "com.ua", "com.ru", "net.ru", "org.ru",
        "co.il", "com.il", "org.il",
        "com.sa", "com.eg", "com.ng", "com.ke",
        "com.pk", "com.bd", "com.ph", "com.vn",
    }
)


def strip_www(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def registrable_domain(host: str) -> str:
    """Reduce a hostname to its registrable domain.

    ``www.hackerone.com`` -> ``hackerone.com``; ``blog.qbsco.net`` ->
    ``qbsco.net``; ``shop.example.co.uk`` -> ``example.co.uk``. Bare IPs and
    single-label hosts return themselves. This is the R6 one-flag footgun
    fix: never treat ``www.`` as the apex of a distinct domain.
    """
    host = strip_www(host or "")
    if not host or host[0].isdigit() or ":" in host:  # IPv4 / IPv6 / port junk
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def canonical_target(target: str) -> str:
    """Partition key for a run: lowercase, www-stripped, registrable-reduced."""
    target = (target or "").strip().lower()
    for scheme in ("https://", "http://"):
        if target.startswith(scheme):
            target = target[len(scheme):]
    target = target.split("/")[0].split(":")[0]
    return registrable_domain(target) or target


def slugify_target(target: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", canonical_target(target)).strip("-") or "unknown-target"


def is_foreign_host(host: str, target: str) -> bool:
    """True when ``host`` cannot belong to ``target``'s registrable domain."""
    return registrable_domain(host) != canonical_target(target)


def host_of(url: str) -> str:
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]+)", url or "")
    host = m.group(1) if m else (url or "").split("/")[0]
    return host.split("@")[-1].split(":")[0]


# ---------------------------------------------------------------------------
# Partitioned artifact I/O
# ---------------------------------------------------------------------------


class TargetMismatch(Exception):
    """A record from another engagement reached a single-target merge."""


def artifact_path(root: str | Path, pipeline: str, target: str, name: str) -> Path:
    path = Path(root) / pipeline / slugify_target(target) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def stamp_target(record: Mapping[str, Any], target: str) -> dict:
    """Return a copy of ``record`` carrying ``target``; refuse cross-target.

    Refusal covers both a stamped target that disagrees AND a URL whose
    registrable domain does not belong to the target: a qbsco run must not
    write try.discourse.org URLs into its artifact, which is exactly how the
    shared ``url_validation.jsonl`` got poisoned.
    """
    canonical = canonical_target(target)
    existing = record.get("target")
    if existing and canonical_target(existing) != canonical:
        raise TargetMismatch(
            f"record for target {existing!r} cannot be stamped as {target!r}"
        )
    url = str(record.get("url", ""))
    if url:
        host_reg = registrable_domain(host_of(url))
        if host_reg and host_reg != canonical:
            raise TargetMismatch(
                f"record URL {url!r} (registrable {host_reg!r}) does not belong "
                f"to target {canonical!r}; write it to this target's own file"
            )
    out = dict(record)
    out["target"] = canonical
    return out


def append_jsonl(path: str | Path, records: Iterable[Mapping[str, Any]], target: str) -> int:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with path.open("a", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(stamp_target(record, target), sort_keys=True) + "\n")
            written += 1
    return written


def read_jsonl(
    path: str | Path,
    target: Optional[str] = None,
    *,
    on_foreign: str = "skip",
) -> tuple[list[dict], dict]:
    """Read a JSONL artifact, keeping only records that belong to ``target``.

    Returns ``(records, audit)`` where audit counts every skipped record and
    why — the loud counterpart of the old wholesale read. ``target=None``
    reads everything (legacy mode; avoid in new code).
    """
    path = Path(path)
    records: list[dict] = []
    audit: dict[str, int] = {"skipped_foreign_target": 0, "skipped_unattributed": 0, "skipped_malformed": 0}
    if not path.exists():
        return records, audit
    want = canonical_target(target) if target else None
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                audit["skipped_malformed"] += 1
                continue
            if want is None:
                records.append(record)
                continue
            got = record.get("target")
            if not got:
                got = registrable_domain(host_of(str(record.get("url", "")))) or None
            if got is None:
                audit["skipped_unattributed"] += 1
                continue
            if canonical_target(got) != want:
                audit["skipped_foreign_target"] += 1
                continue
            records.append(record)
    return records, audit


def merge_records(
    existing: Iterable[Mapping[str, Any]],
    incoming: Iterable[Mapping[str, Any]],
    *,
    key: str = "url",
    target: Optional[str] = None,
    on_foreign: str = "skip",
) -> tuple[list[dict], dict]:
    """Merge validation records by ``key`` WITHOUT cross-target blending.

    This is the drop-in for the url_endpoint/validate.py:747-760 merge.
    The old code merged every previous record regardless of origin. Here a
    record whose (stamped or URL-inferred) target differs from ``target`` is
    skipped with a loud count by default; ``on_foreign="raise"`` turns it
    into a hard failure for call sites that should never see foreign data
    at all.
    """
    merged: dict[str, dict] = {}
    audit: dict[str, int] = {"merged": 0, "replaced": 0, "skipped_foreign_target": 0, "skipped_unattributed": 0}
    want = canonical_target(target) if target else None

    def _belongs(record: Mapping[str, Any]) -> bool | None:
        got = record.get("target")
        if not got:
            got = registrable_domain(host_of(str(record.get("url", "")))) or None
        if got is None:
            return None
        return canonical_target(got) == want if want else True

    for record in list(existing) + list(incoming):
        belongs = _belongs(record)
        if belongs is None:
            audit["skipped_unattributed"] += 1
            continue
        if belongs is False:
            if on_foreign == "raise":
                got = record.get("target") or registrable_domain(
                    host_of(str(record.get("url", "")))
                )
                raise TargetMismatch(
                    f"foreign record for target {got!r} reached a merge scoped "
                    f"to {want!r}"
                )
            audit["skipped_foreign_target"] += 1
            continue
        k = str(record.get(key))
        if k in merged:
            audit["replaced"] += 1
        else:
            audit["merged"] += 1
        merged[k] = dict(record)
    return list(merged.values()), audit


# ---------------------------------------------------------------------------
# One-time migration for the shared artifact files
# ---------------------------------------------------------------------------


def split_legacy_jsonl(src: str | Path, dest_root: str | Path, pipeline: str, name: str = "url_validation.jsonl") -> dict:
    """Split the legacy shared ``url_validation.jsonl`` into per-target files.

    Groups by each record's stamped target, or the registrable domain of the
    record's URL when unstamped. Returns a report mapping target -> count
    (plus ``_unattributed``); nothing is silently dropped.
    """
    src = Path(src)
    dest_root = Path(dest_root)
    buckets: dict[str, list[dict]] = {}
    report: dict[str, int] = {}
    if src.exists():
        with src.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    report["_malformed"] = report.get("_malformed", 0) + 1
                    continue
                target = record.get("target") or registrable_domain(host_of(str(record.get("url", ""))))
                key = canonical_target(target) if target else "_unattributed"
                buckets.setdefault(key, []).append(dict(record))
    for target, records in buckets.items():
        if target == "_unattributed":
            out = dest_root / pipeline / "_unattributed" / name
        else:
            out = artifact_path(dest_root, pipeline, target, name)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8") as fh:
            for record in records:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
        report[target] = len(records)
    report["_files_total"] = len(buckets)
    return report
