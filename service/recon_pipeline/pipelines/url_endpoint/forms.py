"""Derive the parameter surface a page's own markup declares.

The passive stage reads URLs and the ``jscrawl`` stage reads JavaScript bundles.
Neither has ever looked at a page's **body**, so a whole class of parameter has
been invisible: the field names a ``<form>`` submits.  A live URL set of a
WordPress site is a good illustration — every parameter it carries is a cache
buster on a stylesheet (``?ver=1702058037``) or a post id, and an engine aiming a
body technique at that set has nothing to aim at.  The names that make a body
surface exist are written in the HTML the passive stage already knows the URL of.

What this module does
---------------------
Fetch the page URLs the ``extract`` stage classified as pages, parse each one's
forms with the stdlib parser, and emit ``parameters.jsonl``-shaped rows for the
controls that are actually submitted.  The row shape is the extract stage's, so
every downstream consumer (the graph's ``observed_parameter`` edges, the engine's
seed) reads form parameters with no change at all.

The rules that keep it honest
-----------------------------
* **The markup is the only evidence.**  A control name is recorded because a
  ``<form>`` in the response says the application reads that name.  Nothing here
  guesses a parameter from a path, an extension or a heuristic.
* **A name and a position, never a value.**  The same discipline the extract and
  ``jscrawl`` stages already follow: a prefilled ``<input value=...>`` is
  somebody's real data and is never read.
* **GET forms are query parameters.**  A form with ``method="get"`` (the spec's
  default when the attribute is absent) submits its fields in the query string, so
  its rows carry ``location="query"`` even though the evidence came from a body.
  Only ``post`` (and any unknown method, which HTML treats as ``get``) decides
  ``body``.  Recording every form as ``body`` would mislabel half of them.
* **A control outside a form is submitted nowhere**, so it is not a parameter.
  ``<input>`` elements that are not descendants of a ``<form>`` describe nothing
  the application reads from a request.
* **Controls whose name is not a parameter are refused by type.**  A
  ``type="submit"`` value is a button label, and a ``type="file"`` part is a file,
  not a string a payload can be placed in.  Sending a parameter for either would
  be spend with no hypothesis behind it.

One request per place
---------------------
The candidate set is the ``page``-kind URL rows, deduplicated by ``(host, path)``
*after* canonicalisation: ``/list?p=1`` and ``/list?p=2`` are one form to read and
one request to spend.  The cap (``max_pages``) is applied to *fetched* pages, and
the pages it excludes are counted (``form_truncated``), so a bounded run is
distinguishable from a broken one — the same accounting ``jscrawl`` uses.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from . import params
from .prefilter import now_iso

#: Pages fetched per run.  A form is usually on a landing page, an account page or
#: a search page, so the first few dozen pages of a target hold nearly all of the
#: surface; a bigger cap buys mostly duplicates.  Overridable by ``URL_FORMS_MAX_PAGES``.
MAX_PAGES = 40

#: Per-response read cap (characters).  A page bigger than this is parsed from its
#: prefix: the alternative is an unbounded read of an attacker-controlled body.
MAX_PAGE_BYTES = 2_000_000

#: Bounds on one page and one run.  Every one of them is a counted refusal,
#: never a silent truncation: 20 forms and 50 fields is far past any real page,
#: and 5 000 rows is more than the whole corpus carried before this stage.
MAX_FORMS_PER_PAGE = 20
MAX_FIELDS_PER_PAGE = 50
MAX_ROWS_PER_RUN = 5_000

#: ``<script>`` types whose body is a JSON document rather than code.  A page
#: that ships one is declaring a payload shape; the keys are recorded (as
#: ``kind="json"``) but — unlike a form control — they are *not* admitted to the
#: engine's input gate by default.  A form control is evidence the server reads a
#: name; a JSON key is evidence a document contains one.  See ``INPUT_KINDS`` in
#: ``service/vuln_engine/seed/from_graph.py``.
JSON_SCRIPT_TYPES = frozenset({"application/json", "application/ld+json"})

#: Dotted-key depth for a JSON document (``{"user": {"id": 1}}`` -> ``user.id``).
JSON_KEY_DEPTH = 4

#: ``<input>`` types whose value is not a string the application reads.
#: ``submit``/``button``/``reset``/``image`` are control labels or actions;
#: ``file`` is a stream, not a parameter.
NON_PARAMETER_INPUT_TYPES = frozenset({"submit", "button", "reset", "image", "file"})

#: The HTML spec's default for a missing ``type`` attribute.
DEFAULT_INPUT_TYPE = "text"

#: Methods a form can submit with.  A browser treats an unknown method as ``get``.
FORM_METHODS = frozenset({"get", "post"})

#: Where a form's fields end up.  The row's ``location`` vocabulary is the extract
#: stage's, extended with the position it never had evidence for.
LOCATION_QUERY = "query"
LOCATION_BODY = "body"

#: The ``kind`` a form-derived row carries, beside the extract stage's ``page``.
KIND_FORM = "form"
#: The ``kind`` an embedded-JSON-key row carries (see ``JSON_SCRIPT_TYPES``).
KIND_JSON = "json"


@dataclass(frozen=True)
class FormField:
    """One named control, with the form that would submit it."""

    name: str
    #: ``input`` / ``select`` / ``textarea`` — the element, for a reader.
    element: str
    #: The ``<input type>`` (empty for ``select``/``textarea``).
    type: str
    #: The form's ``action`` exactly as the markup spells it (may be relative).
    action: str
    #: ``get`` or ``post``, normalised the way a browser would.
    method: str
    enctype: str = ""


@dataclass
class PageForms:
    """What one page's markup declares."""

    fields: list[FormField] = field(default_factory=list)
    forms: int = 0
    #: Raw bodies of ``<script type="application/json">`` blocks, in order.
    json_blocks: list[str] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.fields)


class _FormParser(HTMLParser):
    """Collect the named controls of every ``<form>`` in one document.

    A single ``_current`` form is tracked rather than a stack: the HTML spec
    forbids nested forms, and a browser that meets one ignores the inner start
    tag.  Ignoring it here too keeps the parse close to what would be submitted.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.page = PageForms()
        self._current: tuple[str, str, str] | None = None
        self._forms_started = 0
        self._in_json_script = False
        self._json_buffer: list[str] = []

    # -- form context ------------------------------------------------------ #
    def handle_starttag(self, tag: str, attrs) -> None:
        attributes = {str(name).lower(): (value or "") for name, value in attrs}
        if tag == "form":
            if self._current is not None:
                # Nested start tag: a browser ignores it, so the outer form stays.
                return
            method = (attributes.get("method") or "").strip().lower()
            if method not in FORM_METHODS:
                method = "get"
            self._forms_started += 1
            if self._forms_started > MAX_FORMS_PER_PAGE:
                # Over the per-page budget: keep the accounting honest by not
                # opening a form whose fields will not be recorded.
                self._current = None
                return
            self._current = (
                (attributes.get("action") or "").strip(),
                method,
                (attributes.get("enctype") or "").strip().lower(),
            )
            self.page.forms += 1
            return

        if tag == "script":
            script_type = (attributes.get("type") or "").split(";")[0].strip().lower()
            if script_type in JSON_SCRIPT_TYPES:
                self._in_json_script = True
                self._json_buffer = []
            return

        if self._current is None:
            return

        if tag == "input":
            input_type = (attributes.get("type") or DEFAULT_INPUT_TYPE).strip().lower()
            if input_type in NON_PARAMETER_INPUT_TYPES:
                return
            self._add(attributes.get("name"), "input", input_type)
        elif tag in ("select", "textarea"):
            self._add(attributes.get("name"), tag, "")

    def handle_startendtag(self, tag: str, attrs) -> None:
        # ``<input/>`` is written self-closed often enough that the strict parser
        # reports it through this hook instead of ``handle_starttag``.
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None
        elif tag == "script" and self._in_json_script:
            self.page.json_blocks.append("".join(self._json_buffer))
            self._in_json_script = False
            self._json_buffer = []

    def handle_data(self, data: str) -> None:
        if self._in_json_script:
            self._json_buffer.append(data)

    # -- internals --------------------------------------------------------- #
    def _add(self, name: str | None, element: str, input_type: str) -> None:
        clean = (name or "").strip()
        if not clean:
            return
        if len(self.page.fields) >= MAX_FIELDS_PER_PAGE:
            return
        assert self._current is not None
        action, method, enctype = self._current
        self.page.fields.append(
            FormField(
                name=clean,
                element=element,
                type=input_type,
                action=action,
                method=method,
                enctype=enctype,
            )
        )


def parse_forms(html: str) -> PageForms:
    """Every submitted control in *html*, in document order.

    Malformed markup is not an error: the stdlib parser tolerates it, and a
    document that raises still yields whatever was read before the failure rather
    than discarding a real page's surface.
    """
    parser = _FormParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # pragma: no cover - the stdlib parser is very tolerant
        pass
    return parser.page


def extract_json_keys(payload: object, *, max_depth: int = JSON_KEY_DEPTH) -> list[str]:
    """Dotted key paths in a JSON document, depth-capped and sorted.

    Arrays contribute their elements' keys under the enclosing path (the shape
    repeats, so sampling the first elements is enough) and never an index — an
    index is not a name any application reads.
    """
    keys: set[str] = set()

    def walk(value: object, prefix: str, depth: int) -> None:
        if depth < 0:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                name = str(key).strip()
                if not name:
                    continue
                path = f"{prefix}.{name}" if prefix else name
                keys.add(path)
                walk(item, path, depth - 1)
        elif isinstance(value, (list, tuple)):
            for item in list(value)[:5]:
                walk(item, prefix, depth - 1)

    walk(payload, "", max_depth)
    return sorted(keys)


def json_rows(
    page_url: str,
    page: PageForms,
    *,
    discovered_by: str = "url_endpoint:forms",
) -> list[dict[str, object]]:
    """Rows for the keys of the page's embedded JSON documents.

    ``kind="json"`` and ``location="body"``: the page is declaring a document
    shape.  Weaker evidence than a form control, and labelled as such — the
    engine's input gate does not admit this kind, so the graph records the
    observation without buying probe budget for it.
    """
    rows: dict[tuple[str, str, str], dict[str, object]] = {}
    parts = urlsplit(page_url)
    if not parts.hostname:
        return []
    for block in page.json_blocks:
        try:
            payload = json.loads(block)
        except (json.JSONDecodeError, TypeError, ValueError):
            continue
        for name in extract_json_keys(payload):
            key = (page_url, name, LOCATION_BODY)
            rows.setdefault(
                key,
                {
                    "parameter": name,
                    "url": page_url,
                    "host": parts.hostname.lower(),
                    "location": LOCATION_BODY,
                    "kind": KIND_JSON,
                    "classification": params.classify(name, kind=KIND_JSON),
                    "discovered_by": [discovered_by],
                },
            )
    return [rows[key] for key in sorted(rows)]


def location_of(method: str) -> str:
    """Where a form's fields are submitted: the query for GET, the body for POST."""
    return LOCATION_BODY if method == "post" else LOCATION_QUERY


def page_url_of(page_url: str) -> str:
    """The page itself, with the query removed — one place, one request."""
    parts = urlsplit(page_url)
    path = parts.path or "/"
    return f"{parts.scheme}://{parts.netloc}{path}" if parts.scheme else path


def parameter_rows(
    page_url: str,
    page: PageForms,
    *,
    discovered_by: str = "url_endpoint:forms",
) -> list[dict[str, object]]:
    """``parameters.jsonl`` rows for every submitted control on *page*.

    Each row names the URL the form *submits to* (the ``action``, resolved against
    the page), not the page the form was found on: that is where the parameter is
    read, and it is the URL an engine has to aim at.  An empty ``action`` submits
    to the page itself, which is what a relative resolution of ``""`` gives.
    """
    rows: dict[tuple[str, str, str], dict[str, object]] = {}
    for control in page.fields:
        target = urljoin(page_url, control.action) if control.action else page_url
        parts = urlsplit(target)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        url = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
        if parts.query:
            url = f"{url}?{parts.query}"
        location = location_of(control.method)
        key = (url, control.name, location)
        rows.setdefault(
            key,
            {
                "parameter": control.name,
                "url": url,
                "host": parts.hostname.lower(),
                "location": location,
                "kind": KIND_FORM,
                "classification": params.classify(
                    control.name, kind=KIND_FORM, path=parts.path
                ),
                "discovered_by": [discovered_by],
            },
        )
    return [rows[key] for key in sorted(rows)]


def crawl(
    page_urls: list[str],
    *,
    fetcher,
    scope=None,
    max_pages: int = MAX_PAGES,
    max_bytes: int = MAX_PAGE_BYTES,
    eligible=None,
    max_per_host: int | None = None,
    failures_out: list[dict[str, object]] | None = None,
) -> tuple[list[dict[str, object]], dict[str, int]]:
    """Fetch in-scope pages and derive their form parameters.

    ``fetcher(url) -> (status, text)`` is injected — production passes the stealth
    session's GET, tests pass a table, exactly as ``jscrawl`` does.  A host without
    an in-scope verdict is refused *before* its page is requested, and the refusal
    is counted: a silent skip would be indistinguishable from a harvest gap.

    ``eligible(host)`` is the validation-driven prefilter: a host the validation
    stage measured silent is skipped and counted (``form_prefiltered``), never
    silently dropped.  ``max_per_host`` keeps one big host from consuming the
    whole page budget.  ``failures_out``, when given, receives one row per
    attempted-and-failed fetch, so 1 400 timeouts stay visible instead of being a
    number in a summary.
    """
    # ``form_`` prefix on every key: the summary merges stage counts flat, and
    # ``parameters``/``pages`` are already the extract stage's numbers.
    counts = {
        "form_pages": 0,
        "form_fetched": 0,
        "form_failed": 0,
        "form_scope_refused": 0,
        "form_duplicates": 0,
        "form_pages_with_forms": 0,
        "form_fields": 0,
        "form_json_documents": 0,
        "form_json_keys": 0,
        "form_parameters": 0,
        "form_rows": 0,
        "form_rows_capped": 0,
        "form_truncated": 0,
        "form_prefiltered": 0,
        "form_per_host_capped": 0,
    }
    seen_places: set[tuple[str, str]] = set()
    collected: list[dict[str, object]] = []
    per_host: dict[str, int] = {}

    for page_url in page_urls:
        if counts["form_fetched"] >= max_pages:
            counts["form_truncated"] += 1
            continue
        parts = urlsplit(page_url)
        host = (parts.hostname or "").lower()
        place = (host, parts.path or "/")
        if place in seen_places:
            counts["form_duplicates"] += 1
            continue
        seen_places.add(place)
        counts["form_pages"] += 1

        if scope is not None:
            verdict = scope.check_host(host)
            if getattr(verdict, "state", "") != "in_scope":
                counts["form_scope_refused"] += 1
                continue

        if eligible is not None and not eligible(host):
            counts["form_prefiltered"] += 1
            continue
        if max_per_host is not None and per_host.get(host, 0) >= max_per_host:
            counts["form_per_host_capped"] += 1
            continue
        per_host[host] = per_host.get(host, 0) + 1

        status, text = fetcher(page_url)
        if status is None or status >= 400 or not text:
            counts["form_failed"] += 1
            if failures_out is not None:
                failures_out.append(
                    {
                        "url": page_url,
                        "host": host,
                        "reason": (
                            "no response"
                            if status is None
                            else f"http {status}"
                            if status >= 400
                            else "empty body"
                        ),
                        "observed_at": now_iso(),
                    }
                )
            continue
        counts["form_fetched"] += 1

        page = parse_forms(text[:max_bytes])
        if not page.forms and not page.json_blocks:
            continue
        counts["form_pages_with_forms"] += 1
        counts["form_fields"] += len(page.fields)
        counts["form_json_documents"] += len(page.json_blocks)
        page_rows = parameter_rows(page_url, page) + json_rows(page_url, page)
        counts["form_json_keys"] += sum(
            1 for row in page_rows if row["kind"] == KIND_JSON
        )
        for row in page_rows:
            if len(collected) >= MAX_ROWS_PER_RUN:
                counts["form_rows_capped"] += 1
                continue
            collected.append(row)

    unique: dict[tuple[object, object, object], dict[str, object]] = {}
    for row in collected:
        unique[(row["url"], row["parameter"], row["location"])] = row
    rows = [unique[key] for key in sorted(unique)]
    counts["form_rows"] = len(rows)
    counts["form_parameters"] = len({str(row["parameter"]) for row in rows})
    return rows, counts


__all__ = [
    "DEFAULT_INPUT_TYPE",
    "FormField",
    "JSON_KEY_DEPTH",
    "JSON_SCRIPT_TYPES",
    "KIND_FORM",
    "KIND_JSON",
    "MAX_FIELDS_PER_PAGE",
    "MAX_FORMS_PER_PAGE",
    "MAX_ROWS_PER_RUN",
    "LOCATION_BODY",
    "LOCATION_QUERY",
    "MAX_PAGE_BYTES",
    "MAX_PAGES",
    "NON_PARAMETER_INPUT_TYPES",
    "PageForms",
    "crawl",
    "extract_json_keys",
    "json_rows",
    "location_of",
    "page_url_of",
    "parameter_rows",
    "parse_forms",
]
