"""P0-4 (R4), part 2: form, JSON-key and path-segment parameter discovery.

Reference drop-in for the extract stage's discovery half
(``service/recon_pipeline/pipelines/url_endpoint/extract.py`` and a new
consumer for the JS crawl output). Stdlib only — ``html.parser``, ``json``.

The gap analysis (R4): "There is no form-field, hidden-input, route-segment
or JSON-key discovery anywhere." Archives only give cache-busters; these
three extractors are the supply the engine's surfaces were starving for.
They run over content recon already paid for: validated HTML pages, JSON API
bodies, and URL routes from the harvest.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import urljoin, urlsplit

from param_quality import normalize_parameter_name

# ---------------------------------------------------------------------------
# HTML forms (including hidden inputs — the classic stored-input surface)
# ---------------------------------------------------------------------------


class _FormCollector(HTMLParser):
    _NON_FIELD_TYPES = {"submit", "button", "image", "reset"}

    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._current: Optional[dict] = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._current = {
                "action": a.get("action") or "",
                "method": (a.get("method") or "GET").upper(),
                "fields": [],
            }
        elif self._current is not None and tag in ("input", "select", "textarea", "button"):
            name = a.get("name")
            if not name:
                return
            ftype = (a.get("type") or tag).lower()
            if ftype in self._NON_FIELD_TYPES:
                return  # submit/reset/button controls never become surfaces
            self._current["fields"].append(
                {"name": name, "kind": ftype, "raw_type": tag}
            )

    def handle_endtag(self, tag):
        if tag == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def extract_forms(html: str, base_url: str = "") -> list[dict]:
    """Extract forms with fields and their TRUE location.

    GET forms serialize into the query string -> location "query";
    POST forms send the body -> location "body". The action URL is
    absolutified against ``base_url``. Hidden inputs are included — they are
    precisely the ``server_stores_input`` surface class.
    """
    collector = _FormCollector()
    try:
        collector.feed(html or "")
        collector.close()
    except Exception:
        pass
    out = []
    for form in collector.forms:
        method = form["method"] or "GET"
        location = "query" if method == "GET" else "body"
        fields = [
            {"name": normalize_parameter_name(f["name"]), "kind": f["kind"], "location": location}
            for f in form["fields"]
        ]
        out.append(
            {
                "url": urljoin(base_url, form["action"]) if form["action"] else base_url,
                "method": method,
                "location": location,
                "fields": fields,
            }
        )
    return out


def form_field_observations(forms: Iterable[dict], base_url: str = "") -> list[dict]:
    """Flatten extract_forms output into observed_parameter records."""
    out = []
    for form in forms:
        for field in form.get("fields", []):
            out.append(
                {
                    "url": form.get("url") or base_url,
                    "name": field["name"],
                    "location": field["location"],
                    "source": "form",
                }
            )
    return out


# ---------------------------------------------------------------------------
# JSON API keys -> body parameters
# ---------------------------------------------------------------------------


def extract_json_keys(payload: Any, max_depth: int = 4, prefix: str = "") -> set[str]:
    """Distinct dotted key paths in a JSON body (nested included, depth-capped).

    Contract: every object key is recorded at its full dotted path, and
    containers are recorded too (they are addressable as whole objects).
    An API that answers ``{"user": {"id": 1, "role": "viewer"}}`` yields
    ``user``, ``user.id`` and ``user.role``; arrays repeat their shape, so
    only a sample is walked and list indices are not part of the path.
    """
    keys: set[str] = set()
    if max_depth < 0 or payload is None:
        return keys
    if isinstance(payload, Mapping):
        for k, v in payload.items():
            norm = normalize_parameter_name(str(k))
            if not norm:
                continue
            path = f"{prefix}.{norm}" if prefix else norm
            keys.add(path)
            keys |= extract_json_keys(v, max_depth - 1, prefix=path)
    elif isinstance(payload, (list, tuple)):
        for item in payload[:5]:  # arrays repeat their shape; sample a few
            keys |= extract_json_keys(item, max_depth - 1, prefix=prefix)
    return keys


def json_key_observations(body: str, url: str, max_depth: int = 4) -> list[dict]:
    """Parse a JSON response body and emit body-location observations."""
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return []
    return [
        {"url": url, "name": k, "location": "body", "source": "json_api"}
        for k in sorted(extract_json_keys(payload, max_depth=max_depth))
    ]


# ---------------------------------------------------------------------------
# Route segments -> path parameters
# ---------------------------------------------------------------------------

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_HEX_RE = re.compile(r"^[0-9a-f]{8,}$", re.IGNORECASE)
_INT_RE = re.compile(r"^\d{1,19}$")
# Conservative slug: must contain a digit somewhere, else every English
# word ("profile", "settings") becomes a path parameter.
_SLUG_RE = re.compile(r"^[0-9a-z][0-9a-z-]*\d[0-9a-z-]*[0-9a-z]$", re.IGNORECASE)

_PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z0-9_]+)\}|:([a-zA-Z][a-zA-Z0-9_]*)")


def looks_like_identifier(segment: str) -> bool:
    """Numeric ids, UUIDs, long hex, digit-bearing slugs: IDOR surface."""
    s = (segment or "").strip()
    if not s or len(s) > 64:
        return False
    return bool(_UUID_RE.fullmatch(s) or _HEX_RE.fullmatch(s) or _INT_RE.fullmatch(s) or _SLUG_RE.fullmatch(s))


def extract_path_params(url_or_pattern: str) -> list[dict]:
    """Discover path parameters from a URL or a route pattern.

    Two sources, both location "path":
      * explicit placeholders: ``/users/{id}/profile`` or ``/users/:id``
        (JS frameworks and route tables are full of these — feed them from
        the jscrawl fix, R7);
      * concrete identifier segments: ``/users/42/profile`` -> ``path_2``.
    """
    pattern_part = url_or_pattern.split("?", 1)[0]
    out: list[dict] = []
    for m in _PLACEHOLDER_RE.finditer(pattern_part):
        name = m.group(1) or m.group(2)
        out.append({"name": name, "location": "path", "source": "route_placeholder"})
    if out:
        return out
    path = urlsplit(url_or_pattern).path if "://" in url_or_pattern else pattern_part
    segments = [s for s in path.split("/") if s]
    for i, seg in enumerate(segments):
        if looks_like_identifier(seg) and i > 0:
            out.append({"name": f"path_{i}", "value": seg, "location": "path", "source": "url_segment"})
    return out
