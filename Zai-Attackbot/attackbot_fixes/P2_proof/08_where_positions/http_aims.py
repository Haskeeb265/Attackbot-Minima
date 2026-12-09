"""P2-8 (E6): payload physically in the position it claims — all five.

Reference drop-in for ``techniques/common.py`` (it has ``with_parameter``,
``header_request``, ``json_body_request``, ``with_url_parameter`` but no
path builder, no form builder, no raw-XML builder, and every technique's
``_aim`` — ssti/probes.py:123-137, xss_reflected/probes.py:137-157 — sends
``with_parameter`` for everything except header/url).

Problem being fixed (gap analysis E6):
  * ``where="body"`` sent ``GET .../item?q=<payload>`` — no body, no POST.
    Only SQLi built a JSON body; nothing ever sent a form body.
  * ``where="path"`` sent ``.../users/42/profile?42=<payload>`` — the path
    was never touched.
  * Browser confirmation probes are built the same way, so confirmation was
    aimed at the wrong place too.
  * ``where="url"`` without a ``{param}``/``:param`` placeholder raises
    ValueError inside ``probes()``; ``seed/validate.py`` accepts the surface
    and ``technique_probes()`` has no try/except, so ONE malformed
    declaration aborts the whole engagement.

Contract implemented here:
  * One builder per position, all returning the same ``RequestSpec``
    (method, url, headers, body, position, param). Techniques and browser
    verifiers consume the SAME builder — one source of truth for aiming.
  * ``aim(surface, payload)`` dispatches on ``where``; unknown or
    unsatisfiable aiming raises ``AimError`` (a refusal, not a crash) and
    the caller skips that surface, recording it.
  * ``validate_seed_surface`` runs at seed assembly (seed/validate.py) so a
    bad surface is REFUSED before the run starts, never fatal mid-run.
  * Acceptance: for every position, the payload is physically present in
    that position (query value / form field / JSON field / path segment /
    header value / substituted URL), asserted by parsing the built request.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

POSITIONS = ("query", "body", "path", "header", "url")
BODY_STYLES = ("form", "json")
PLACEHOLDER_STYLES = ("brace", "colon")

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")


class AimError(ValueError):
    """Aiming failed: the surface declaration cannot be satisfied.

    Deliberately NOT a bare ValueError (the old crash), so the driver can
    catch it, refuse that one surface, record the reason and continue the
    engagement instead of aborting it.
    """


class SeedValidationError(ValueError):
    """A manually/graph-seeded surface is malformed; refuse at assembly."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("invalid seed surface: " + "; ".join(problems))


@dataclass
class RequestSpec:
    method: str
    url: str
    headers: dict = field(default_factory=dict)
    body: Optional[str] = None
    position: str = ""
    param: str = ""
    note: str = ""


# ---------------------------------------------------------------------------
# Query position
# ---------------------------------------------------------------------------


def query_request(url: str, param: str, payload: str) -> RequestSpec:
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
    query.append((param, payload))
    return RequestSpec(
        method="GET",
        url=urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment)),
        position="query",
        param=param,
    )


# ---------------------------------------------------------------------------
# Body positions: form, JSON, raw XML (the XXE fix lives here too)
# ---------------------------------------------------------------------------


def form_body_request(url: str, param: str, payload: str) -> RequestSpec:
    body = urlencode({param: payload})
    return RequestSpec(
        method="POST",
        url=url,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=body,
        position="body",
        param=param,
        note="form",
    )


def json_body_request(url: str, param: str, payload: str) -> RequestSpec:
    body = json.dumps({param: payload})
    return RequestSpec(
        method="POST",
        url=url,
        headers={"Content-Type": "application/json"},
        body=body,
        position="body",
        param=param,
        note="json",
    )


def xml_body_request(url: str, xml: str) -> RequestSpec:
    """Raw XML body with a real XML content type.

    The old XXE builder produced a JSON object ``{"xml": ...}`` and then
    overrode Content-Type to application/xml — an XML parser rejects it
    before resolving any entity. This builder takes the XML string as-is.
    """
    return RequestSpec(
        method="POST",
        url=url,
        headers={"Content-Type": "application/xml"},
        body=xml,
        position="body",
        param="",
        note="xml",
    )


# ---------------------------------------------------------------------------
# Header position
# ---------------------------------------------------------------------------


def header_request(url: str, param: str, payload: str) -> RequestSpec:
    if not _HEADER_NAME_RE.fullmatch(param or ""):
        raise AimError(f"param {param!r} is not a valid header name")
    return RequestSpec(
        method="GET",
        url=url,
        headers={param: payload},
        position="header",
        param=param,
    )


# ---------------------------------------------------------------------------
# Path and URL positions (placeholder substitution)
# ---------------------------------------------------------------------------


def _find_placeholder(url: str, param: str) -> Optional[tuple[str, str]]:
    if f"{{{param}}}" in url:
        return f"{{{param}}}", "brace"
    parts = urlsplit(url)
    colon = f":{param}"
    for segment in parts.path.split("/"):
        if segment == colon:
            return colon, "colon"
    return None


def _substitute(url: str, param: str, payload: str) -> str:
    found = _find_placeholder(url, param)
    if found is None:
        raise AimError(
            f"where='path'/'url' requires a placeholder for param {param!r} "
            f"({{{param}}} or :{param}) in the URL; got {url!r}"
        )
    token, _style = found
    return url.replace(token, quote(payload, safe=""), 1)


def path_request(url: str, param: str, payload: str) -> RequestSpec:
    return RequestSpec(
        method="GET",
        url=_substitute(url, param, payload),
        position="path",
        param=param,
    )


def url_request(url: str, param: str, payload: str) -> RequestSpec:
    return RequestSpec(
        method="GET",
        url=_substitute(url, param, payload),
        position="url",
        param=param,
    )


# ---------------------------------------------------------------------------
# The aim dispatcher every technique (and browser verifier) uses
# ---------------------------------------------------------------------------


def _get(surface: Any, key: str, default: Any = None) -> Any:
    if isinstance(surface, Mapping):
        return surface.get(key, default)
    return getattr(surface, key, default)


def aim(surface: Any, payload: str, body_style: Optional[str] = None) -> RequestSpec:
    """Build the request that puts ``payload`` in the surface's position.

    ``body_style``: None -> take the surface's ``body_style`` hint,
    defaulting to "form". "form"/"json" force it. Techniques that do not
    know the endpoint's flavor should arm one probe per style (the README's
    recommendation) — the aim dispatcher makes that a two-line arm.
    """
    url = str(_get(surface, "url") or "")
    param = str(_get(surface, "param") or "")
    where = str(_get(surface, "where") or "query")
    if where not in POSITIONS:
        raise AimError(f"unknown where {where!r}; expected one of {POSITIONS}")
    if not url or not param:
        raise AimError(f"surface needs url and param; got url={url!r} param={param!r}")

    if where == "query":
        return query_request(url, param, payload)
    if where == "header":
        return header_request(url, param, payload)
    if where == "path":
        return path_request(url, param, payload)
    if where == "url":
        return url_request(url, param, payload)
    # body
    style = body_style or str(_get(surface, "body_style") or "form")
    if style == "json":
        return json_body_request(url, param, payload)
    if style == "form":
        return form_body_request(url, param, payload)
    raise AimError(f"unknown body_style {style!r}; expected one of {BODY_STYLES}")


# ---------------------------------------------------------------------------
# Seed validation: refuse bad surfaces at assembly, never crash mid-run
# ---------------------------------------------------------------------------


def validate_seed_surface(surface: Any) -> list[str]:
    """All reasons this surface cannot be aimed; empty list means valid."""
    problems: list[str] = []
    url = str(_get(surface, "url") or "")
    param = str(_get(surface, "param") or "")
    where = str(_get(surface, "where") or "query")

    if where not in POSITIONS:
        problems.append(f"where {where!r} not in {POSITIONS}")
    if not url:
        problems.append("missing url")
    else:
        parts = urlsplit(url)
        if not parts.scheme or not parts.netloc:
            problems.append(f"url {url!r} has no scheme/host")
    if not param:
        problems.append("missing param")

    if where in ("path", "url") and url and param and _find_placeholder(url, param) is None:
        problems.append(
            f"where={where!r} requires a placeholder ({param} or :{param}) in the url"
        )
    if where == "header" and param and not _HEADER_NAME_RE.fullmatch(param):
        problems.append(f"param {param!r} is not a valid header name")
    body_style = str(_get(surface, "body_style") or "form")
    if where == "body" and body_style not in BODY_STYLES:
        problems.append(f"body_style {body_style!r} not in {BODY_STYLES}")
    return problems


def validate_seed_surfaces(surfaces: Iterable[Any]) -> tuple[list, list]:
    """Split a seed list into (valid, refused) — the seed/validate.py hook.

    The old behaviour: seed/validate.py accepted malformed url-position
    surfaces, and technique_probes() crashed the whole run on the first
    one. New behaviour: assembly refuses them, records why, continues.
    """
    valid: list = []
    refused: list = []
    for surface in surfaces:
        problems = validate_seed_surface(surface)
        if problems:
            refused.append({"surface": surface, "problems": problems})
        else:
            valid.append(surface)
    return valid, refused
