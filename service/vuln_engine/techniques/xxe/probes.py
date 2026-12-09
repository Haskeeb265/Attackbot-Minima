"""The probe grammar for XML External Entity injection, as data.

One probe, carrying two things at once:

**the XXE payload** — an XML document with an external entity that references a
per-probe collaborator URL (delivered as an OOB sentinel, not a real URL, since
a technique is pure and cannot ask the OOB transport for anything). The driver
substitutes the real URL just before the request is built.

**the echo canary** — the body the collaborator returns for that probe. If the
response to our request contains that body, the server very likely fetched our
URL: a lead, in the reflection class. Explicitly *not* the finding — a cached
page, a proxy error, or a reflected parameter can all produce that echo.

The oracle is therefore :data:`ORACLE_REFLECTION` here and
:data:`ORACLE_OOB_INTERACTION` for the verifier. Two oracles for one attempt,
in two different classes — the shape of independent verification.
"""

from __future__ import annotations

from ...kernel.technique import (
    KIND_HTTP,
    ORACLE_REFLECTION,
    Hypothesis,
    ProbeSpec,
    oob_sentinel,
)
from ..common import raw_body_request, with_parameter
from .manifest import XXE_PAYLOAD

NAME = "xxe"

#: What our collaborator answers on an ``/oob/<probe>`` path. The probe id is
#: appended so the echo is per-probe.
COLLABORATOR_TOKEN = "vuln-engine-collaborator"

#: Content type every XXE probe carries.
XML_CONTENT_TYPE = "application/xml"


def probe_id(hypothesis: Hypothesis) -> str:
    """The probe id, as one string, so the sentinel, the request and the confirmation all name the same attempt."""
    return f"{NAME}:{hypothesis.surface.host}:{hypothesis.surface.param}"


def echo_token(probe: str) -> str:
    """The collaborator response body a successful fetch would bring back."""
    return f"{COLLABORATOR_TOKEN}:{probe}"


def collaborator_path(probe: str) -> str:
    """The path the interaction must have arrived on."""
    return f"/oob/{probe}"


def probes(hypothesis: Hypothesis) -> list[ProbeSpec]:
    """The single triggering probe for *hypothesis*."""
    surface = hypothesis.surface
    probe = probe_id(hypothesis)
    sentinel = oob_sentinel(probe)
    payload = XXE_PAYLOAD.format(sentinel=sentinel)

    if surface.where == "body":
        # The body is the XML document itself, carried verbatim. It used to be a
        # JSON object (``{"xml": "<...>"}``) with the content type overridden
        # to ``application/xml`` — a parser asked to read a document it was
        # never sent, which is a probe whose result could only ever be a
        # false negative.
        url, headers, content = raw_body_request(
            surface, payload, XML_CONTENT_TYPE
        )
        detail: dict = {
            "url": url,
            "method": "POST",
            "headers": headers,
            "content": content,
        }
    else:
        detail = {
            "url": with_parameter(surface.url, surface.param, payload),
            "method": "GET",
        }

    return [
        ProbeSpec(
            id=probe,
            kind=KIND_HTTP,
            host=surface.host,
            detail=detail,
            oracle=ORACLE_REFLECTION,
            canary=echo_token(probe),
            mark=COLLABORATOR_TOKEN,
            noise={
                "requests_per_surface": 1,
                "burstiness": 0.0,
                "fingerprint_distance": 0.0,
                "requires_browser": False,
            },
            produces="reflection",
        )
    ]


__all__ = [
    "COLLABORATOR_TOKEN",
    "NAME",
    "XXE_PAYLOAD",
    "XML_CONTENT_TYPE",
    "collaborator_path",
    "echo_token",
    "probe_id",
    "probes",
]
