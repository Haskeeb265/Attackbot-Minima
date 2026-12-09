"""Seed safety: a declaration the grammar cannot aim at is refused, not fatal.

Two layers, tested separately:

* ``seed/validate.py`` — assembly-time diagnosis, one named problem per surface,
  so the operator sees the defect before any traffic;
* ``scheduler/driver.py`` — the runtime guard for a surface that reached the
  probe builder anyway (an assembled/accreted seed). One unaimable surface must
  not abort the engagement: the arm is recorded as refused and the rest runs.
"""

from __future__ import annotations

from service.vuln_engine.kernel.technique import EngagementSeed, Surface
from service.vuln_engine.registry import TechniqueRegistry
from service.vuln_engine.scheduler.driver import AimError, Engine, technique_probes
from service.vuln_engine.seed.validate import aim_problem, validate_seed


def _surface(where: str, *, url: str = "https://t.example/page", param: str = "q") -> Surface:
    return Surface(url=url, host="t.example", param=param, where=where)


# --------------------------------------------------------------------------- #
# assembly-time diagnosis
# --------------------------------------------------------------------------- #


def test_where_url_without_a_placeholder_is_named() -> None:
    problem = aim_problem(_surface("url", url="https://t.example/page", param="id"))
    assert "placeholder" in problem
    assert "id" in problem


def test_where_url_with_a_placeholder_passes() -> None:
    assert aim_problem(_surface("url", url="https://t.example/users/{id}", param="id")) == ""
    assert aim_problem(_surface("url", url="https://t.example/users/:id", param="id")) == ""


def test_a_body_surface_without_a_parameter_is_named() -> None:
    for where in ("body", "path", "header"):
        problem = aim_problem(_surface(where, param=""))
        assert "parameter name" in problem, where


def test_a_param_less_query_surface_is_legitimate() -> None:
    # A service/cloud endpoint is a param-less query surface by construction.
    assert aim_problem(_surface("query", param="")) == ""


def test_validate_seed_reports_the_aim_defect_not_a_where_defect() -> None:
    registry = TechniqueRegistry.discover(strict=False)
    seed = EngagementSeed(
        target="t.example",
        surfaces=(_surface("query"), _surface("url", url="https://t.example/page", param="x")),
    )
    (problem,) = validate_seed(seed, registry)
    assert problem.surface.where == "url"
    assert "placeholder" in problem.reason


# --------------------------------------------------------------------------- #
# the runtime guard
# --------------------------------------------------------------------------- #


def test_one_unaimable_surface_does_not_abort_the_run(build_gate, clock) -> None:
    registry = TechniqueRegistry(
        [r for r in TechniqueRegistry.discover(strict=False).all() if r.name == "ssti"]
    )
    seed = EngagementSeed(
        target="127.0.0.1",
        surfaces=(
            # A url surface assembled *after* validation: no placeholder in the path.
            Surface(
                url="http://127.0.0.1:8080/search",
                host="127.0.0.1",
                param="q",
                where="url",
                capability="public_param",
            ),
            Surface(
                url="http://127.0.0.1:8080/search",
                host="127.0.0.1",
                param="q",
                capability="public_param",
            ),
        ),
    )
    gate = build_gate()
    report = Engine(seed, gate=gate, log=gate.log, clock=clock, registry=registry).run()

    assert report.counts["arms_refused"] == 1
    # The good query surface still ran and produced its hypothesis.
    assert report.counts["probes_run"] >= 1


def test_the_builder_refusal_is_an_aim_error() -> None:
    import pytest

    from service.vuln_engine.techniques.common import AimError as CommonAimError
    from service.vuln_engine.techniques.common import with_url_parameter

    assert AimError is CommonAimError
    assert issubclass(AimError, ValueError)
    with pytest.raises(AimError):
        with_url_parameter("https://t.example/page", "id", "7")


def test_technique_probes_still_raises_for_the_guard_to_catch() -> None:
    from service.vuln_engine.techniques.ssti import Ssti

    surface = _surface("url", url="https://t.example/page", param="q")
    hypothesis = Ssti().hypotheses(surface)[0]
    registration = next(
        r for r in TechniqueRegistry.discover(strict=False).all() if r.name == "ssti"
    )
    import pytest

    with pytest.raises(AimError):
        technique_probes(registration, hypothesis)
