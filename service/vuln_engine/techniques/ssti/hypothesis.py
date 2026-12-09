"""The hypothesis: a parameter's value is processed by a server-side template.

The cheapest useful claim: a template expression injected into the parameter
comes back evaluated (``{{7*7}}`` renders as ``49``). That is a lead generator,
not a finding — template engines evaluate expressions on purpose, and the
question is whether the *output* reaches an executable context.

The preconditions are named rather than implied, because the scheduler's Phase 1
job is to enumerate eligible ``(technique × surface)`` pairs from them.
"""

from __future__ import annotations

from ...kernel.technique import (
    CAP_PUBLIC_PARAM,
    Hypothesis,
    Surface,
)

NAME = "ssti"

#: Template expressions that, when evaluated, produce a distinctive numeric
#: result the observation layer can match against. Each entry is ``(payload,
#: expected)``: what we send and what we expect to see reflected back.
EXPRESSIONS: tuple[tuple[str, str], ...] = (
    ("{{7*7}}", "49"),
    ("${7*7}", "49"),
    ("<%= 7*7 %>", "49"),
)


def hypotheses(surface: Surface) -> list[Hypothesis]:
    """The claims worth testing on *surface*. Empty when there is no parameter."""
    if not surface.param:
        return []
    return [
        Hypothesis(
            id=f"{NAME}:{surface.host}:{surface.param}:template",
            technique=NAME,
            surface=surface,
            claim=(
                f"parameter {surface.param!r} is processed by a server-side "
                "template engine (template expression evaluated, not yet proven)"
            ),
            rests_on=CAP_PUBLIC_PARAM,
            preconditions=(CAP_PUBLIC_PARAM,),
        )
    ]


__all__ = ["EXPRESSIONS", "NAME", "hypotheses"]
