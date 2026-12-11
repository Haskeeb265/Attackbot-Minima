"""Advisory classification of an observed parameter: what kind of input is it?

The observation itself never changes.  A parameter the recon layer saw is
recorded with its URL, name, location and kind no matter what this function
thinks of it — deleting rows here would throw away evidence a later consumer may
want, and the engine's own gate is the place that decides what deserves a request
(see ``NON_INPUT_KINDS`` / ``ASSET_EXTENSIONS`` / ``TRACKER_PARAMS`` in
``service/vuln_engine/seed/from_graph.py``).

What this adds is a *label* next to the raw fact, so a human reading the artifact
— or a report — can see at a glance that 84% of a live target's parameter surface
is cache-busting rather than application input:

``cache_buster``
    a cache/version token on a static asset (``ver``, ``v``, ``ts`` … on a css/js
    path).  The same name on a page is *not* forced into this class: ``v`` on a
    page can be a real field.
``tracker``
    an analytics/advertising key (``utm_*``, ``gclid`` …): it belongs to somebody
    else's pipeline, not the target's input surface.
``semantic``
    everything else — the names that could plausibly be application input.

The classification is deliberately conservative: a name is only a cache-buster
when the *artifact kind or extension* says the URL is a static asset, because a
false ``cache_buster`` would hide a real parameter while a false ``semantic`` only
costs one more row through the gate.
"""

from __future__ import annotations

CACHE_BUSTER = "cache_buster"
TRACKER = "tracker"
SEMANTIC = "semantic"

#: Names whose only plausible job on a static asset is defeating a cache.
CACHE_BUSTER_NAMES = frozenset(
    {
        "ver",
        "v",
        "version",
        "rev",
        "revision",
        "ts",
        "timestamp",
        "t",
        "time",
        "cb",
        "cache",
        "cachebust",
        "cachebuster",
        "nocache",
        "_",
    }
)

#: Exact tracker names that carry no prefix.
TRACKER_NAMES = frozenset(
    {
        "gclid",
        "gclsrc",
        "dclid",
        "fbclid",
        "msclkid",
        "yclid",
        "twclid",
        "igshid",
        "mc_cid",
        "mc_eid",
        "ref",
        "ref_src",
        "referrer",
        "_ga",
        "_gl",
        "oly_anon_id",
        "oly_enc_id",
        "vero_id",
        "vero_conv",
        "wickedid",
    }
)

#: Tracker prefixes (analytics platforms own the whole namespace).
TRACKER_PREFIXES = ("utm_",)

#: Kinds whose parameters are almost always cache tokens or build metadata.
ASSET_KINDS = frozenset({"css", "js", "image", "media", "static", "font", "sourcemap"})

#: Extensions that make a URL a static asset regardless of its kind label.
ASSET_EXTENSIONS = (
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
)


def classify(name: str, *, kind: str = "", path: str = "") -> str:
    """Classify one observed parameter; never raises, never drops."""
    lowered = (name or "").strip().lower()
    if not lowered:
        return SEMANTIC
    if lowered in TRACKER_NAMES or lowered.startswith(TRACKER_PREFIXES):
        return TRACKER
    if lowered in CACHE_BUSTER_NAMES and _is_asset(kind=kind, path=path):
        return CACHE_BUSTER
    return SEMANTIC


def _is_asset(*, kind: str, path: str) -> bool:
    if (kind or "").strip().lower() in ASSET_KINDS:
        return True
    lowered = (path or "").split("?", 1)[0].lower()
    return lowered.endswith(ASSET_EXTENSIONS)


__all__ = [
    "ASSET_EXTENSIONS",
    "ASSET_KINDS",
    "CACHE_BUSTER",
    "CACHE_BUSTER_NAMES",
    "SEMANTIC",
    "TRACKER",
    "TRACKER_NAMES",
    "TRACKER_PREFIXES",
    "classify",
]
