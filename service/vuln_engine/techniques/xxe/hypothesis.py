"""The hypothesis: the surface's parameter can make the server fetch a URL
through XML parsing.

It fires only on a **claimed** capability
(:data:`CAP_INFLUENCE_REMOTE_FETCH`). The engine has no cheap way to establish
that a server fetches URLs, so it does not pretend to. The operator claims it,
the hypothesis is tested, and the collaborator decides whether the claim was
true.
"""

from __future__ import annotations

from ...kernel.technique import (
    CAP_INFLUENCE_REMOTE_FETCH,
    Hypothesis,
    Surface,
)

NAME = "xxe"


def hypotheses(surface: Surface) -> list[Hypothesis]:
    """The claims worth testing on *surface*. Empty unless it claims the capability.

    The predicate reads the surface's whole claim set, not the single strongest
    spelling: a parameter whose strongest claim is ordinary
    ``public_param`` and whose measured/declared set also carries the
    remote-fetch claim is a legitimate XXE surface, and comparing ``capability``
    alone silently dropped it (the measured ``surfaces=1, hypotheses=0``).
    """
    if not surface.param or not surface.claims(CAP_INFLUENCE_REMOTE_FETCH):
        return []
    return [
        Hypothesis(
            id=f"{NAME}:{surface.host}:{surface.param}:fetch",
            technique=NAME,
            surface=surface,
            claim=(
                f"parameter {surface.param!r} makes the server fetch a URL we supply "
                "through XML external entity processing (claimed capability, not yet measured)"
            ),
            rests_on=CAP_INFLUENCE_REMOTE_FETCH,
            preconditions=(CAP_INFLUENCE_REMOTE_FETCH,),
        )
    ]


__all__ = ["NAME", "hypotheses"]
