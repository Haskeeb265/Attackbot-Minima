"""Seed validation: the operator's declarations, held to the registry's grammar.

Batch 2, Phase 4. ``Surface.where`` speaks five positions — ``query``/``body``/
``path``/``header``/``url`` — but no registered technique's probing grammar
accepts ``header`` or ``url`` yet: the classic probing techniques and the
two-gate flow both probe query/body/path parameters, and the LLM junctions
already refuse anything outside ``query``/``body``/``path``. A surface declared
at a position nobody can probe used to be **silently skipped** — filtered out by
``EngagementSeed.with_param`` or gated off technique by technique — which is
exactly the "the scanner said nothing, so there was nothing" failure the
engine's design exists to prevent.

The gate here is the same shape as the capability gate: the accepted set is
*derived from the registry* (``TechniqueRegistry.accept_where`` — a manifest's
``gate_where`` when it declares one, the classic core default when it does
not), so a technique that starts accepting ``header`` widens the accepted set
by declaring it, and the gate moves with the registry. Nothing else edits a
second copy of the vocabulary.

:func:`validate_seed` returns one problem string per refused surface, with the
surface's label and the *named* reason — the report and the CLI print it, the
operator fixes the declaration or drops the surface. The failure is loud at
assembly, before any scheduling work, never a quiet skip at probe time.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..kernel.technique import EngagementSeed, Surface
from ..registry import TechniqueRegistry
from ..techniques.common import (
    PARAM_REQUIRED_WHERE,
    URL_PLACEHOLDER_HINT,
    has_url_placeholder,
)

#: The reason spelled on every where-refusal — one sentence, shared, so a
#: report's reasons and a test's assertions read the same words. Since batch
#: 3's item 3.2 ``xss_reflected`` accepts all five positions, so with the
#: stock registry nothing is refused; the gate still fires for any registry
#: whose techniques accept fewer.
HEADER_URL_NOTE = (
    "no registered technique's probing grammar accepts it — a position is "
    "probeable exactly when some registered technique's grammar aims there"
)


@dataclass(frozen=True)
class SurfaceProblem:
    """One refused surface, with the reason it cannot run."""

    surface: Surface
    reason: str

    def to_dict(self) -> dict:
        return {
            "surface": self.surface.key,
            "param": self.surface.param,
            "where": self.surface.where,
            "label": self.surface.label,
            "reason": self.reason,
        }


def validate_seed(
    seed: EngagementSeed, registry: TechniqueRegistry | None
) -> list[SurfaceProblem]:
    """Every declared surface no registered technique accepts, with the reason.

    ``registry=None`` (no techniques discovered at all) is *not* this gate's
    problem: an engine with no techniques has bigger problems, and refusing
    every surface on its behalf would misreport the cause. The gate fires only
    when there is a registry to derive the accepted set from.
    """
    if registry is None:
        return []
    accepted = registry.accept_where()
    problems: list[SurfaceProblem] = []
    for surface in seed.surfaces:
        if surface.where not in accepted:
            problems.append(
                SurfaceProblem(
                    surface=surface,
                    reason=(
                        f"where={surface.where!r} is not accepted by any registered "
                        f"technique's grammar (accepted: {', '.join(sorted(accepted))}); "
                        f"{HEADER_URL_NOTE}"
                    ),
                )
            )
            continue
        aim = aim_problem(surface)
        if aim:
            problems.append(SurfaceProblem(surface=surface, reason=aim))
    return problems


def aim_problem(surface: Surface) -> str:
    """Why this surface's declaration cannot be *aimed at*, or ``""``.

    The where-gate asks whether some technique speaks this position; this asks
    whether the declaration is buildable at the position it names. They are
    different defects and a surface can have either: a ``where="url"`` surface
    with no placeholder names a position techniques accept but no probe can put
    a value into, and a ``where="body"`` surface with no parameter name is a
    body nothing can be written into. Both used to survive assembly and fail at
    request time, which is where the run aborted.
    """
    if surface.where == "url":
        if not surface.param:
            return "where='url' requires a parameter name (the path placeholder's name)"
        if not has_url_placeholder(surface.url, surface.param):
            return (
                f"where='url' requires {URL_PLACEHOLDER_HINT} "
                f"for parameter {surface.param!r}: {surface.url!r}"
            )
        return ""
    if surface.where in PARAM_REQUIRED_WHERE and not surface.param:
        return f"where={surface.where!r} requires a non-empty parameter name"
    return ""


__all__ = ["HEADER_URL_NOTE", "SurfaceProblem", "aim_problem", "validate_seed"]
