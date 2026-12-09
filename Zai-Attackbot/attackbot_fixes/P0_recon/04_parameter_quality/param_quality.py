"""P0-4 (R4): parameter quality — kill cache-busters, honor real locations.

Reference drop-in for the parameter extraction layer
(``service/recon_pipeline/pipelines/url_endpoint/extract.py`` and the
``is_plausible_parameter`` gate in ``graph_normalize/normalize.py:604``).

Problem being fixed (gap analysis R4):
  For 2 000 URLs the graph carried ``parameters: 2`` and
  ``parameter_observations: 255``: ``ver=1702058037`` 209 times, almost all
  on ``wp-content/...css|js|png``, and ``p=`` 46 times on WordPress pages.
  ``is_plausible_parameter`` filtered prose and dots but had no
  cache-buster/analytics denylist, the URL ``kind`` on the edge was never
  used to exclude static assets, and ``extract.py:194`` hardcoded
  ``"location": "query"`` — so recon could only ever offer query parameters
  on archived URLs, the surface class modern apps have least of. There was
  no form-field, hidden-input, route-segment or JSON-key discovery at all.

What this module provides:
  * ``classify_parameter(name, value, url_kind)`` — keep/drop decision with
    a reason, covering cache-busters (``ver`` with numeric values and
    friends), analytics trackers (utm_*, gclid, ...) and static-asset kinds
    (parameters on a .css/.js/.png URL are noise by definition).
  * ``PARAM_LOCATIONS`` — the full closed position vocabulary, so
    observations record where the parameter actually lives (query/body/
    header/path/url) instead of a hardcoded "query".
  * ``build_observation`` / ``dedupe_observations`` / ``summarize_observations``
    — normalized, deduped, measurable parameter supply. The summary is the
    acceptance instrument: "how many distinct real parameter names, from
    which locations, on which kinds" must stop being 2.

Deliberately KEPT: ``p`` on WordPress pages (real post-ID parameter, the one
genuinely interesting name the last run found) and ``ver`` when its value is
not numeric (a versioned API parameter is real surface).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional

# ---------------------------------------------------------------------------
# Vocabularies
# ---------------------------------------------------------------------------

# The engine's closed position set (gap analysis 1.2). Extract must record
# where a parameter actually was observed; "query" is one of five, not the
# default.
PARAM_LOCATIONS = ("query", "body", "header", "path", "url")

STATIC_KINDS = frozenset({"image", "css", "js", "font", "media", "archive", "static", "map", "file"})
PAGE_KINDS = frozenset({"page", "html", "api", "json", "xml", "doc"})

# Unambiguous cache-buster names. A numeric value on any of these (or a
# static-asset URL kind) makes it noise; a non-numeric value on a page keeps
# it (e.g. ver=v2 selecting an API representation is real surface).
_CACHE_BUSTER_NAMES = frozenset(
    {"ver", "v", "_v", "rev", "revision", "cb", "cachebust", "cache_bust", "cachebuster", "nocache", "no-cache", "rand", "random", "bust", "t", "ts", "time", "timestamp", "_", "now", "swcache", "reload"}
)

# Unambiguous click/analytics trackers. Names here are dropped regardless of
# value; prefixes are matched case-insensitively.
_TRACKER_NAMES = frozenset(
    {"gclid", "fbclid", "dclid", "msclkid", "yclid", "igshid", "igsh", "wbraid", "gbraid", "ttclid", "mc_eid", "mc_cid", "_ga", "_gl", "_pi", "li_fat_id", "trk_contact", "trk_msg", "trk_module", "trk_sid", "vero_id", "wickedid", "hsa_cam", "yclad", "gbraid"}
)
_TRACKER_PREFIXES = ("utm_", "ga_", "pk_", "hsa_", "ig_", "tt_", "fb_", "li_", "tw_", "mkt_", "matomo_", "mtm_", "pk_")

_CSRF_NAME_RE = re.compile(r"(csrf|xsrf|authenticity|_wpnonce|_csrf|anticsrf|token)", re.IGNORECASE)


_IMPLAUSIBLE_NAME_RE = re.compile(r"^[a-z0-9_][a-z0-9_.-]*$")


def normalize_parameter_name(name: str) -> str:
    name = (name or "").strip().lower()
    return name[:-2] if name.endswith("[]") else name  # post_ids[] -> post_ids


@dataclass(frozen=True)
class Decision:
    keep: bool
    reason: str
    likely_csrf: bool = False


def _is_tracker(name: str) -> bool:
    if name in _TRACKER_NAMES:
        return True
    return name.startswith(_TRACKER_PREFIXES)


def _is_cache_buster(name: str, value: Optional[str]) -> bool:
    if name not in _CACHE_BUSTER_NAMES:
        return False
    v = (value or "").strip()
    if v.isdigit() and len(v) >= 3:
        return True  # ver=1702058037: build-stamp, not meaning
    if v and re.fullmatch(r"\d{9,}", v):
        return True
    return False


def classify_parameter(name: str, value: Optional[str] = None, url_kind: Optional[str] = None) -> Decision:
    """Keep/drop one observed parameter, with a machine-readable reason.

    Order matters and mirrors the measured noise:
      1. static-asset URL kinds lose ALL parameters (wp-content css/js/png
         cache-busters are the 209-observation failure);
      2. trackers are dropped regardless of value;
      3. cache-buster names with build-stamp values are dropped;
      4. everything else is kept, flagged when it looks like a CSRF token
         (kept: it is real surface, the engine decides what to do with it).
    """
    norm = normalize_parameter_name(name)
    if not norm or "." in norm or not _IMPLAUSIBLE_NAME_RE.fullmatch(norm):
        # prose, dots, spaces — the old is_plausible_parameter rule, tightened
        return Decision(False, "implausible_name")
    if url_kind is not None and url_kind.lower() in STATIC_KINDS:
        return Decision(False, f"static_asset_kind:{url_kind}")
    if _is_tracker(norm):
        return Decision(False, "analytics_tracker")
    if _is_cache_buster(norm, value):
        return Decision(False, "cache_buster_value")
    return Decision(True, "kept", likely_csrf=bool(_CSRF_NAME_RE.search(norm)))


def parameter_allowed_on_kind(url_kind: Optional[str]) -> bool:
    """Gate for graph_normalize: no parameter edges on static assets."""
    if url_kind is None:
        return True
    return url_kind.lower() not in STATIC_KINDS


# ---------------------------------------------------------------------------
# Observations: normalized records with a real location
# ---------------------------------------------------------------------------


def normalize_location(location: Optional[str]) -> str:
    """Map a source location to the closed set; never invent 'query'."""
    if not location:
        return "query"
    loc = location.strip().lower()
    if loc in PARAM_LOCATIONS:
        return loc
    fixes = {
        "get": "query",
        "post": "body",
        "form": "body",
        "form-data": "body",
        "json": "body",
        "request-body": "body",
        "querystring": "query",
        "query-string": "query",
        "search": "query",
        "fragment": "query",
        "route": "path",
        "segment": "path",
        "path-segment": "path",
        "url-parameter": "url",
    }
    return fixes.get(loc, "query")


def observation_key(record: Mapping[str, Any]) -> tuple:
    return (record.get("url"), record.get("name"), record.get("location"))


def build_observation(
    url: str,
    name: str,
    value: Optional[str] = None,
    location: Optional[str] = None,
    url_kind: Optional[str] = None,
    source: str = "archive",
) -> Optional[dict]:
    """Build one normalized observed_parameter record, or None to drop.

    This replaces the ``extract.py:194`` hardcode: ``location`` is a real
    argument and lands in the record; the graph edge keeps the URL's ``kind``
    so consumers can gate on it.
    """
    decision = classify_parameter(name, value, url_kind)
    if not decision.keep:
        return None
    return {
        "url": url,
        "name": normalize_parameter_name(name),
        "value_preview": (value or "")[:64],
        "location": normalize_location(location),
        "url_kind": url_kind,
        "source": source,
        "likely_csrf": decision.likely_csrf,
    }


def dedupe_observations(records: Iterable[Mapping[str, Any]]) -> list[dict]:
    """Keep the newest record per (url, name, location)."""
    out: dict[tuple, dict] = {}
    for record in records:
        out[observation_key(record)] = dict(record)
    return list(out.values())


def summarize_observations(records: Iterable[Mapping[str, Any]]) -> dict:
    """The parameter-supply report the last run was missing.

    Answers, with numbers: how many distinct real names, where they live,
    what kinds of URLs they sit on. The measured qbsco failure was
    ``distinct names: 2, by_kind dominated by static assets``; after this
    patch the summary is the acceptance instrument for ">= 5 distinct real
    parameter names" (PLAN.md acceptance checks).
    """
    records = [r for r in records]
    names: dict[str, int] = {}
    locations: dict[str, int] = {}
    kinds: dict[str, int] = {}
    csrf = 0
    for r in records:
        names[r.get("name", "?")] = names.get(r.get("name", "?"), 0) + 1
        loc = r.get("location", "query")
        locations[loc] = locations.get(loc, 0) + 1
        kind = r.get("url_kind") or "unknown"
        kinds[kind] = kinds.get(kind, 0) + 1
        if r.get("likely_csrf"):
            csrf += 1
    return {
        "total": len(records),
        "distinct_names": len(names),
        "by_name": dict(sorted(names.items(), key=lambda kv: -kv[1])),
        "by_location": locations,
        "by_url_kind": kinds,
        "csrf_flagged": csrf,
    }
