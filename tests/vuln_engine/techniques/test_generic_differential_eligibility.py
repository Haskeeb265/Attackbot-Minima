"""Why a technique's eligibility must test its armhood predicate.

``generic_differential`` composes session plans.  Its ``surfaces()`` used to
return every surface whose capability the plan table names — forty of them on the
measured graph — while ``hypotheses()`` returned nothing unless a surface
declared ``access_differs_by_session``.  The result was forty "eligible"
surfaces and zero arms: the silent arm ``eligibility.py`` explicitly exists to
prevent, live in the derivation it was supposed to guard.
"""

from __future__ import annotations

from service.vuln_engine.kernel.technique import (
    CAP_ACCESS_DIFFERS_BY_SESSION,
    CAP_PUBLIC_PARAM,
    EngagementSeed,
    Surface,
)
from service.vuln_engine.techniques.generic_differential import GenericDifferential


def _surface(url: str, capability: str) -> Surface:
    return Surface(url=url, host="t.example", param="p", where="query", capability=capability)


def test_only_public_param_surfaces_yield_no_surfaces_and_no_arms() -> None:
    """The measured shape: 40 public-param surfaces, zero session claim."""
    technique = GenericDifferential()
    seed = EngagementSeed(
        target="t.example",
        surfaces=tuple(_surface(f"https://t.example/{i}", CAP_PUBLIC_PARAM) for i in range(40)),
    )

    surfaces = technique.surfaces(seed)
    arms = [h for surface in surfaces for h in technique.hypotheses(surface)]

    assert surfaces == []
    assert arms == []
    # The invariant this test exists for.
    assert bool(surfaces) == bool(arms)


def test_a_session_claim_makes_surfaces_and_arms_agree() -> None:
    technique = GenericDifferential()
    surfaces = (
        _surface("https://t.example/1", CAP_PUBLIC_PARAM),
        _surface("https://t.example/2", CAP_ACCESS_DIFFERS_BY_SESSION),
    )
    seed = EngagementSeed(target="t.example", surfaces=surfaces)

    eligible = technique.surfaces(seed)
    arms = [h for surface in eligible for h in technique.hypotheses(surface)]

    assert eligible
    assert arms
    assert bool(eligible) == bool(arms)
