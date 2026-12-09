"""Shared pure helpers for techniques — the folder's ``common``.

One function, and it is here rather than duplicated in each technique folder
because building a parameterised URL is the one piece of arithmetic every
parameterised technique needs, and two copies of it would eventually disagree
about encoding.

It is *not* a home for technique logic. Each technique still owns its own
hypotheses, probes and interpretation; if something here started to know what a
vulnerability is, the contract would be leaking.
"""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from ..kernel.technique import Surface

#: The content type every JSON-body probe carries. Declared once: a technique
#: that spelled it differently per technique would drift from the one spelling
#: servers actually dispatch on.
JSON_CONTENT_TYPE = "application/json"
#: The content type a form-body probe carries — the other half of "the value
#: travels in the body". An endpoint that expects a form will not read a JSON
#: body, and vice versa, so the two are separate probes, not one guess.
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"


class AimError(ValueError):
    """A surface a probe cannot aim at — refused loudly, never quietly mishandled.

    A subclass of ``ValueError`` on purpose: the builder's historical contract
    was ``ValueError``, so every existing caller and test keeps working while
    the driver can catch *this* refusal specifically — a builder refusing an
    unusable declaration, never a bug being swallowed.
    """


#: The positions whose probe is unbuildable without a declared parameter name.
#: ``query``/``url`` are excluded: a param-less query surface is a legitimate
#: endpoint-only asset (the service/cloud kinds), and a ``url`` surface is
#: refused on its missing placeholder instead.
PARAM_REQUIRED_WHERE: frozenset[str] = frozenset({"body", "path", "header"})

#: The placeholder spellings ``with_url_parameter`` accepts in a path.
URL_PLACEHOLDER_HINT = "a '{param}' or ':param' placeholder in the URL"


# --------------------------------------------------------------------------- #
# DOM placement markers (the xss_dom contract's shared spelling)
# --------------------------------------------------------------------------- #

#: Marker-name prefix that separates *placement* answers from *execution*
#: markers on the browser transport's one boolean channel. A placement marker is
#: named ``dom:<mark>:<question>`` and its answer is read as a **context name
#: string**, not a boolean; every other marker stays a plain boolean predicate.
#: The prefix exists so the observation layer can tell the two families apart by
#: name — the transport stays deliberately dumb and coercing.
DOM_MARKER_PREFIX = "dom:"

#: The questions a placement probe asks the DOM, as marker-name suffixes. Every
#: question is a **boolean predicate** — the transport's marker channel coerces
#: answers to bool, so a placement is established by which questions answer
#: true, never by a string the channel would have flattened. The probe grammar
#: and the observation layer agree on these strings; a renamed question is a
#: breaking change to both, which the invariant test pins.
DOM_Q_PRESENT = "present"
DOM_Q_TEXT = "text"
DOM_Q_ATTR = "attr"
DOM_Q_URLATTR = "urlattr"
DOM_Q_HTML = "html"
DOM_Q_SCRIPT = "script"


def dom_marker(mark: str, question: str) -> str:
    """The placement marker name for *mark*'s answer to *question*."""
    return f"{DOM_MARKER_PREFIX}{mark}:{question}"


def surface_id_prefix(name: str, surface: Surface) -> str:
    """The candidate/hypothesis id prefix for *name* on *surface*.

    ``name`` + host + path (+ query, when the surface carries a fixed one) +
    param — the host appears exactly once, so an id reads
    ``xss_reflected:127.0.0.1:/search:q`` instead of spelling the host twice.
    Every technique derives its ids through this one helper: a spelling this
    widespread is one drift away from two candidates sharing an id, which is
    the bug class the per-context suffixes already caught once.
    """
    parts = urlsplit(surface.url)
    tail = parts.path or "/"
    if parts.query:
        tail = f"{tail}?{parts.query}"
    return f"{name}:{surface.host}:{tail}:{surface.param}"


def with_parameter(url: str, param: str, value: str) -> str:
    """*url* with *param* set to *value*, replacing any existing value.

    The value is percent-encoded, which matters more than it looks: these payloads
    are deliberately full of quotes and angle brackets, and a payload that arrives
    mangled is indistinguishable from a target that sanitised it — the exact false
    lead the observation layer exists to prevent. The server decodes what we
    escaped, so the reflection still contains the raw characters we meant.
    """
    parts = urlsplit(url)
    pairs = [
        (key, item)
        for key, item in parse_qsl(parts.query, keep_blank_values=True)
        if key != param
    ]
    pairs.append((param, value))
    query = "&".join(f"{quote(key, safe='')}={quote(item, safe='')}" for key, item in pairs)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def header_request(
    surface: Surface, param: str, value: str
) -> tuple[str, dict[str, str], str]:
    """``(url, headers, content)`` with ``{param: value}`` riding a header.

    Item 3.2's first new position. Where a query parameter travels in the URL
    and a JSON API's parameter travels in the body, a ``where="header"``
    surface's parameter travels as a request header named after the parameter —
    the shape an app reads ``X-Tenant-Id``-style inputs in. Same return shape
    and the same discipline as :func:`json_body_request`: the transport stays
    dumb, the gate still sees only whitelisted detail fields.
    """
    return surface.url, {param: value}, ""


def url_placeholder(url: str, param: str) -> re.Pattern[str]:
    """The placeholder pattern a ``where="url"`` probe aims at.

    One spelling, used by both the builder and the seed gate: a declaration the
    gate accepts must be one the builder can aim at, or the gate is lying.
    """
    name = re.escape(param)
    return re.compile(rf"\{{{name}\}}|:{name}(?![a-zA-Z0-9_])")


def has_url_placeholder(url: str, param: str) -> bool:
    """True when *url*'s path spells a placeholder for *param*."""
    return bool(param) and bool(
        url_placeholder(url, param).search(urlsplit(url).path)
    )


def with_url_parameter(url: str, param: str, value: str) -> str:
    """*url* with its ``{param}`` / ``:param`` placeholder set to *value*.

    Item 3.2's second new position: a ``where="url"`` surface's parameter is
    part of the URL's own structure, spelled the way the app's routes spell it
    (``/users/{id}`` / ``/users/:id``). The value is percent-encoded like every
    other payload this engine puts on a wire. **Loud, not silent:** a URL with
    no placeholder for *param* is a declaration the probe cannot aim at, so
    this raises instead of quietly injecting somewhere nobody meant — the same
    refusal discipline the seed gate applies at assembly.
    """
    parts = urlsplit(url)
    placeholder = url_placeholder(url, param)
    if not placeholder.search(parts.path):
        raise AimError(
            f"where=url surface has no {{{param}}}/:{param} placeholder to aim "
            f"at: {url!r} — spell the parameter's position in the path"
        )
    path = placeholder.sub(quote(value, safe=""), parts.path)
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))


def with_path_segment(url: str, param: str, value: str) -> str:
    """*url* with *value* physically in the path.

    The ``where="path"`` builder: the payload travels in the path, either
    substituted into a declared ``{param}`` / ``:param`` placeholder (the shape
    an app's routes spell) or, when the declaration carries no placeholder,
    appended as an extra final segment. Appending is deterministic and keeps the
    payload in the path — the one thing a path probe must guarantee; inventing
    which segment was "the parameter's" would be a guess dressed as navigation.
    """
    parts = urlsplit(url)
    name = re.escape(param)
    placeholder = re.compile(rf"\{{{name}\}}|:{name}(?![a-zA-Z0-9_])")
    encoded = quote(value, safe="")
    if placeholder.search(parts.path):
        path = placeholder.sub(encoded, parts.path)
    else:
        base = parts.path if parts.path.endswith("/") else f"{parts.path}/"
        path = f"{base or '/'}{encoded}"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))


def form_body_request(
    surface: Surface, param: str, value: str, *, extra: dict[str, str] | None = None
) -> tuple[str, dict[str, str], str]:
    """``(url, headers, content)`` to carry ``{param: value}`` as a form body.

    The form-encoded twin of :func:`json_body_request`, and the same return
    shape: a body surface's parameter may travel in either encoding, and a
    probe that only knew one of them measures the endpoint's 415, not its
    processing. Companions ride along exactly as they do for the JSON shape;
    ``extra`` adds per-probe fields (a submit button's value) without spending a
    ``Surface`` field on them.
    """
    payload: dict[str, str] = {param: value}
    for name, fixed in (surface.companions or {}).items():
        if name != param:
            payload[name] = fixed
    for name, fixed in (extra or {}).items():
        if name != param:
            payload[name] = fixed
    return surface.url, {"Content-Type": FORM_CONTENT_TYPE}, urlencode(payload)


def raw_body_request(
    surface: Surface, body: str, content_type: str
) -> tuple[str, dict[str, str], str]:
    """``(url, headers, content)`` carrying *body* verbatim under *content_type*.

    The shape-preserving escape hatch for a technique whose body is not JSON or
    a form: an XML document (XXE) is neither, and wrapping it in either encoding
    asks the server to parse a document the technique never meant to send. Same
    detail shape as :func:`json_body_request` by construction — the transport,
    the gate's whitelist and the world log see the same fields.
    """
    return surface.url, {"Content-Type": content_type}, body


def json_body_request(
    surface: Surface, param: str, value: str
) -> tuple[str, dict[str, str], str]:
    """``(url, headers, content)`` to carry ``{param: value}`` as a JSON body.

    The API-program counterpart of :func:`with_parameter`: where a query
    parameter travels in the URL, a JSON API's parameter travels in the body,
    and a probe grammar that only knows ``with_parameter`` silently excludes
    every modern API surface. The URL is the surface's, verbatim — unlike the
    query case there is nothing to encode into it. Companion fields, when the
    operator declared them, ride along as sibling JSON keys (the same protocol
    discipline the stored grammar's form bodies follow).

    Returns the exact ``Http1Effect.perform`` kwargs shape minus ``method``:
    the transport stays dumb, the technique stays pure, and the *gate* still
    sees only whitelisted detail fields — bodies never reach the world log.
    """
    payload: dict[str, str] = {param: value}
    for name, fixed in (surface.companions or {}).items():
        if name != param:
            payload[name] = fixed
    content = json.dumps(payload)
    return surface.url, {"Content-Type": JSON_CONTENT_TYPE}, content


__all__ = [
    "AimError",
    "DOM_MARKER_PREFIX",
    "DOM_Q_ATTR",
    "DOM_Q_HTML",
    "DOM_Q_PRESENT",
    "DOM_Q_SCRIPT",
    "DOM_Q_TEXT",
    "DOM_Q_URLATTR",
    "FORM_CONTENT_TYPE",
    "JSON_CONTENT_TYPE",
    "PARAM_REQUIRED_WHERE",
    "URL_PLACEHOLDER_HINT",
    "dom_marker",
    "form_body_request",
    "has_url_placeholder",
    "header_request",
    "json_body_request",
    "raw_body_request",
    "surface_id_prefix",
    "url_placeholder",
    "with_parameter",
    "with_path_segment",
    "with_url_parameter",
]
