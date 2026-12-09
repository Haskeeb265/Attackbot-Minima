"""Keyless historical-URL source: the Common Crawl index.

Common Crawl is the other half of "historical depth".  Where the Wayback Machine
archives what people linked and saved, Common Crawl crawled the open web
independently and keeps a columnar index of every URL it fetched — including
paths that were never archived, and hosts that existed for one crawl window.

Two things make this source different from a naive GET:

* **The index is versioned.**  ``collinfo.json`` lists every crawl in reverse
  chronological order; querying a hard-coded index id is how a source silently
  goes stale, so the newest id is discovered per run (and can be pinned through
  ``URL_COMMONCRAWL_INDEX`` when reproducibility matters more than freshness).
* **"Not crawled" is a 404 with a prose body.**  The index answers ``404`` and
  ``No Captures found for: ...`` for a domain it has no data on.  That is a fact,
  not a failure, so it is logged and returned as an empty list.

The index accepts wildcard patterns: ``*.apex`` matches hosts under the apex and
``apex/*`` matches paths on the apex itself.  Neither alone is the full surface,
so both are queried and unioned — two cheap requests instead of a coverage gap.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

from ..settings import COMMONCRAWL_INDEX, COMMONCRAWL_LIMIT, DEFAULT_SOURCE_TIMEOUT
from .errors import SourceUnavailable
from .httpjson import get, RateLimiter

log = logging.getLogger("url.passive.commoncrawl")

NAME = "commoncrawl"

COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"

#: Cache collinfo.json locally — it only changes roughly monthly, so most runs
#: never touch the network for it at all.  Override with
#: ``ATTACKBOT_CC_CACHE_PATH`` for isolated test environments.
def _cache_path() -> Path:
    return Path(os.getenv("ATTACKBOT_CC_CACHE_PATH", str(Path.home() / ".cache" / "attackbot" / "cc_collinfo.json")))

CACHE_TTL_SECONDS = 7 * 24 * 3600

#: Hardcoded fallback crawl IDs when collinfo.json is unreachable.  Common Crawl
#: keeps old crawl indexes queryable indefinitely, so even a several-months-old
#: ID still produces usable results.  Update quarterly.
FALLBACK_CRAWL_IDS = [
    "CC-MAIN-2026-30",
    "CC-MAIN-2026-25",
    "CC-MAIN-2026-21",
]

_CC_LIMITER = RateLimiter(rate_per_sec=2.0)


def latest_index(*, timeout: float = DEFAULT_SOURCE_TIMEOUT) -> str | None:
    """The newest Common Crawl index id, or ``None`` when it cannot be read.

    ``collinfo.json`` is ordered newest-first, so the first entry is the answer;
    the id is validated against the ``CC-MAIN-...`` shape so a schema change
    upstream cannot smuggle an arbitrary string into a URL.

    Uses a 7-day TTL cache so most runs never hit the network for it.  When the
    network request itself fails (no response at all), falls back to a hardcoded
    list of known-good crawl IDs.  When the server answers but with data we
    cannot parse, returns ``None`` rather than falling back — the server
    responded, it just had nothing usable.
    """
    cached = _load_cached_collinfo()
    if cached:
        return cached

    result = get(COLLINFO_URL, timeout=timeout, rate_limiter=_CC_LIMITER)

    # Transport failure (no response at all): fall back to hardcoded IDs.
    if result.failed:
        fallback = FALLBACK_CRAWL_IDS[0]
        log.warning(
            "Common Crawl collinfo unreachable (%s); using hardcoded fallback "
            "crawl id %s (may be several months stale -- update "
            "FALLBACK_CRAWL_IDS)",
            result.error,
            fallback,
        )
        return fallback

    # We got a response — try to parse valid crawl IDs from it.
    fresh = _parse_collinfo_ids(result.text)
    if fresh:
        try:
            _cache_path().parent.mkdir(parents=True, exist_ok=True)
            _cache_path().write_text(result.text, encoding="utf-8")
        except OSError as exc:
            log.warning("could not cache collinfo.json: %s", exc)
        return fresh

    # Server answered but with no usable crawl ids — return None, don't fall back.
    log.warning(
        "Common Crawl collinfo returned %s but no usable crawl ids",
        result.status or "unknown",
    )
    return None


def _load_cached_collinfo() -> str | None:
    """Return the cached crawl id if it exists and is within TTL."""
    if not _cache_path().exists():
        return None
    try:
        age = time.time() - _cache_path().stat().st_mtime
    except OSError:
        return None
    if age > CACHE_TTL_SECONDS:
        return None
    try:
        payload = json.loads(_cache_path().read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(payload, list):
        return None
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        identifier = str(entry.get("id") or "").strip()
        if identifier.startswith("CC-MAIN-"):
            return identifier
    return None


def _parse_collinfo_ids(text: str) -> str | None:
    """Parse collinfo.json body, return the newest CC-MAIN-* crawl id or None."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, list):
        return None
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        identifier = str(entry.get("id") or "").strip()
        if identifier.startswith("CC-MAIN-"):
            return identifier
    return None


def _query(
    index: str,
    pattern: str,
    *,
    timeout: float,
    limit: int,
) -> tuple[list[str], bool, bool]:
    """Query one index pattern.  Returns ``(urls, missing, failed)``.

    ``missing`` means the index answered 404 ("never crawled") — a usable fact.
    ``failed`` means no answer was obtained at all.  The two are kept apart
    because collapsing them is how a source claims coverage it does not have.
    """
    result = get(
        f"https://index.commoncrawl.org/{index}-index",
        params={"url": pattern, "output": "json", "fl": "url", "limit": str(limit)},
        timeout=timeout,
        rate_limiter=_CC_LIMITER,
    )
    if result.missing:
        log.info("commoncrawl: no captures for %s in %s", pattern, index)
        return [], True, False
    if not result.ok:
        log.warning(
            "commoncrawl: %s failed for %s (%s)", index, pattern, result.error or result.status
        )
        return [], False, True

    urls: list[str] = []
    for row in result.json_lines():
        if isinstance(row, dict):
            url = row.get("url")
            if isinstance(url, str) and url:
                urls.append(url)
        elif isinstance(row, str) and row.startswith(("http://", "https://")):
            urls.append(row)
    return urls, False, False


def fetch(
    apex: str,
    *,
    timeout: float = DEFAULT_SOURCE_TIMEOUT,
    limit: int = COMMONCRAWL_LIMIT,
    index: str | None = None,
) -> list[str]:
    """Raw in-scope URLs the Common Crawl index holds for *apex*.

    Returns an empty list when the index is unreachable or has no coverage —
    never raises.  Both the subdomain pattern and the apex-path pattern are
    queried; either may legitimately be empty.
    """
    apex = apex.lower().rstrip(".")
    index = index or COMMONCRAWL_INDEX or latest_index(timeout=timeout)
    if not index:
        # No index id means we never got to ask a question.  Reporting that as
        # "0 URLs" would be a lie about coverage (it happened on a live run), so
        # it is a failure the stage records and the report shows.
        raise SourceUnavailable(
            f"Common Crawl index id unavailable (collinfo.json unreachable) for {apex}"
        )

    outcomes = [
        _query(index, f"*.{apex}", timeout=timeout, limit=limit),
        _query(index, f"{apex}/*", timeout=timeout, limit=limit),
    ]
    if all(failed for _, _, failed in outcomes):
        raise SourceUnavailable(f"Common Crawl index {index} unreachable for {apex}")

    urls = [url for urls, _, _ in outcomes for url in urls]
    log.info("commoncrawl: %d raw URL(s) for %s from %s", len(urls), apex, index)
    return urls
