"""P1-5 (E1): surface selection — deduped, diverse, value-ranked, explained.

Reference drop-in for ``seed/from_graph.py`` (the selection lives around
``from_graph.py:153``: ``DEFAULT_MAX_SURFACES = 40``; ``collect_candidates``
sorts by ``(-score, url, param)``; the graph read is capped at
``DEFAULT_URL_LIMIT = 2000`` against 3 062 URL nodes).

Problem being fixed (gap analysis E1):
  45 graph candidates -> 40 surfaces, ALL ``https://qbsco.net/?p=...`` on one
  host with one parameter name. Selection was score-then-alphabetical, with
  no diversity constraint per (host, path, param-name), no exclusion of
  static-asset kinds, and no preference for HTML pages — so 40 slots were
  burned on one endpoint, and ~1 000 URLs were never inspected because of
  the read cap.

What this module changes:
  * dedupe key ``(host, path, param_name)`` — one surface per distinct
    endpoint+parameter, keeping the best-ranked member. 45 ``?p=`` variants
    collapse to 1; the freed slots go to distinct endpoints instead of the
    alphabetically first 40 duplicates.
  * static-asset kinds (css/js/image/...) are excluded; page-like kinds are
    preferred (rank: kind -> evidence -> score -> url, deterministic).
  * per-host cap: with more than one host, each host gets at most
    ``ceil(max_surfaces / n_hosts)`` slots so one host can never fill the
    run. With a single host it is a no-op (the qbsco case).
  * every drop is explained: the SelectionReport says what the cap spent the
    budget on and what it discarded, and reports unused slots instead of
    silently under-filling.
  * ``DEFAULT_URL_LIMIT`` should be raised/paginated in from_graph — the
    README documents the one-line change; the selector itself receives the
    full candidate list.

Candidate dicts are graph-shaped (url, param, kind, evidence_state, score)
so the real ``from_graph.collect_candidates`` output can be passed through
unchanged.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import urlsplit

# Keep in sync with the engine's position vocabulary.
STATIC_KINDS = frozenset({"image", "css", "js", "font", "media", "archive", "static", "map", "file"})
PAGE_KINDS = frozenset({"page", "html", "api", "json", "xml", "doc"})

_KIND_RANK = {kind: 0 for kind in PAGE_KINDS}
_KIND_RANK.update({kind: 1 for kind in STATIC_KINDS})
_DEFAULT_KIND_RANK = 2

_EVIDENCE_RANK = {
    "actively_verified": 0,
    "passive": 1,
    "needs_review": 2,
    "unverified": 3,
    "historical": 4,
    "dead": 5,
}


def url_parts(url: str) -> tuple[str, str]:
    parts = urlsplit(url if "://" in url else "//" + url)
    host = (parts.netloc or "").lower()
    return host, parts.path or "/"


def dedupe_key(candidate: Mapping[str, Any]) -> tuple[str, str, str]:
    """One surface per (host, path, param name) — the E1 core fix."""
    host, path = url_parts(str(candidate.get("url", "")))
    return (host, path, str(candidate.get("param") or ""))


def _candidate_rank(candidate: Mapping[str, Any]) -> tuple:
    kind = str(candidate.get("kind") or "")
    evidence = str(candidate.get("evidence_state") or "")
    # static kinds are filtered before ranking, but rank defensively anyway
    return (
        _KIND_RANK.get(kind, _DEFAULT_KIND_RANK),
        _EVIDENCE_RANK.get(evidence, 4),
        -int(candidate.get("score") or 0),
        str(candidate.get("url", "")),
        str(candidate.get("param") or ""),
    )


@dataclass
class SelectionReport:
    kept: list = field(default_factory=list)
    dropped: list = field(default_factory=list)  # [{candidate, reason}]
    unused_slots: int = 0
    summary: dict = field(default_factory=dict)

    @property
    def drop_counts(self) -> dict:
        counts: dict[str, int] = {}
        for entry in self.dropped:
            reason = entry["reason"].split(":", 1)[0]
            counts[reason] = counts.get(reason, 0) + 1
        return counts


def select_surfaces(
    candidates: Iterable[Mapping[str, Any]],
    *,
    max_surfaces: int = 40,
    per_host_cap: Optional[int] = None,
) -> SelectionReport:
    """Deduped, host-diverse, value-ranked surface selection.

    ``per_host_cap=None`` auto-balances when more than one host survives
    dedupe: ``ceil(max_surfaces / n_hosts)``. Pass an int to pin it.
    """
    report = SelectionReport()

    # 1. static-asset kinds never become surfaces (params there are
    #    cache-busters — R4 already dropped them at extraction; this is the
    #    belt to that suspenders).
    non_static: list[Mapping[str, Any]] = []
    for cand in candidates:
        kind = str(cand.get("kind") or "")
        if kind in STATIC_KINDS:
            report.dropped.append({"candidate": cand, "reason": f"static_asset_kind:{kind}"})
        else:
            non_static.append(cand)

    # 2. dedupe by (host, path, param), keep the best-ranked member.
    best: dict[tuple, Mapping[str, Any]] = {}
    for cand in non_static:
        key = dedupe_key(cand)
        if key not in best:
            best[key] = cand
            continue
        incumbent = best[key]
        if _candidate_rank(cand) < _candidate_rank(incumbent):
            best[key] = cand
            report.dropped.append({"candidate": incumbent, "reason": "duplicate_endpoint_param"})
        else:
            report.dropped.append({"candidate": cand, "reason": "duplicate_endpoint_param"})

    deduped = sorted(best.values(), key=_candidate_rank)

    # 3. host diversity: no single host may fill the run.
    hosts = {url_parts(str(c.get("url", "")))[0] for c in deduped}
    cap = per_host_cap
    if cap is None:
        cap = math.ceil(max_surfaces / len(hosts)) if len(hosts) > 1 else max_surfaces

    per_host: dict[str, int] = {}
    for cand in deduped:
        host = url_parts(str(cand.get("url", "")))[0]
        if len(report.kept) >= max_surfaces:
            report.dropped.append({"candidate": cand, "reason": "max_surfaces_cap"})
            continue
        if per_host.get(host, 0) >= cap:
            report.dropped.append({"candidate": cand, "reason": f"per_host_cap:{host}"})
            continue
        report.kept.append(cand)
        per_host[host] = per_host.get(host, 0) + 1

    report.unused_slots = max(0, max_surfaces - len(report.kept))
    kept_params = {str(c.get("param") or "") for c in report.kept}
    report.summary = {
        "candidates_in": len(list(candidates)) if not isinstance(candidates, list) else len(candidates),
        "kept": len(report.kept),
        "distinct_hosts": len(per_host),
        "distinct_params": len(kept_params),
        "distinct_endpoints": len({dedupe_key(c) for c in report.kept}),
        "per_host": dict(per_host),
        "drop_counts": report.drop_counts,
    }
    return report


def explain(report: SelectionReport) -> str:
    """Human-readable, operator-facing explanation of the selection.

    Answers the acceptance question "explain what the 40-cap dropped" — and,
    just as important, when the graph offered only duplicates and slots went
    unused, it says THAT, instead of pretending the run covered the target.
    """
    s = report.summary
    lines = [
        f"surface selection: kept {s['kept']} of {s['candidates_in']} candidates",
        f"  distinct endpoints {s['distinct_endpoints']}, hosts {s['distinct_hosts']}, param names {s['distinct_params']}",
        f"  per host: {s['per_host'] or {}}",
    ]
    if s["drop_counts"]:
        lines.append("  dropped: " + ", ".join(f"{k}={v}" for k, v in sorted(s["drop_counts"].items())))
    if report.unused_slots:
        lines.append(
            f"  {report.unused_slots} slots UNUSED: the graph offered too few distinct "
            f"(host, path, param) surfaces — widen recon (parameter quality, new hosts), "
            f"do not duplicate probes on the same endpoint"
        )
    return "\n".join(lines)
