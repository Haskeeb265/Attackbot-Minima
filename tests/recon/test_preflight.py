"""Tests for ``platform.preflight`` — capability readiness before stage 1.

The rules pinned here are the ones that keep a run from turning a missing Docker
image into an empty artifact that reads like a finding:

* a declared requirement that is absent **blocks** its pipeline;
* an optional capability that is absent **degrades** it, and says so;
* an unknown capability string is a blocked pipeline, not an ignored typo;
* the refusal names the flag that lets an operator proceed deliberately.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from service.recon_pipeline.platform import preflight
from service.recon_pipeline.platform.contract import Manifest, Stage
from service.recon_pipeline.platform.registry import Registry
from service.recon_pipeline.platform.runner import Runner

PIPELINES = Path(__file__).resolve().parents[2] / "service/recon_pipeline/pipelines"


def _manifest(name: str, *, requires=(), optional=()) -> Manifest:
    return Manifest(
        name=name,
        title=name,
        asset_types=("x",),
        stages=(Stage("collect"),),
        requires=tuple(requires),
        optional=tuple(optional),
    )


def test_a_missing_image_blocks_the_pipeline_that_needs_it() -> None:
    report = preflight.check(
        [_manifest("ports", requires=("docker:port_service_host_image",))],
        docker_ok=True,
        image_ok=lambda image: False,
    )

    assert report.blocked == ["ports"]
    readiness = report.pipelines["ports"]
    assert readiness.missing == ["docker:port_service_host_image"]
    assert "not built" in readiness.reasons["docker:port_service_host_image"]


def test_a_stopped_daemon_blocks_both_kinds_of_requirement() -> None:
    report = preflight.check(
        [
            _manifest(
                "names",
                requires=("docker", "docker:subdomain_domain_wildcards_image"),
            )
        ],
        docker_ok=False,
        image_ok=lambda image: True,  # irrelevant: no daemon, no image
    )

    assert report.pipelines["names"].missing == [
        "docker",
        "docker:subdomain_domain_wildcards_image",
    ]
    for requirement in report.pipelines["names"].missing:
        assert "Docker is not reachable" in report.capabilities[requirement].reason


def test_an_optional_capability_degrades_instead_of_blocking() -> None:
    report = preflight.check(
        [_manifest("urls", optional=("docker:port_service_host_image",))],
        docker_ok=True,
        image_ok=lambda image: False,
    )

    assert report.blocked == []
    readiness = report.pipelines["urls"]
    assert readiness.ok is True
    assert readiness.degraded == ["docker:port_service_host_image"]
    assert "degraded" in preflight.summarise(report)


def test_a_pipeline_with_no_declarations_costs_no_probe() -> None:
    calls: list[str] = []

    def image_ok(image: str) -> bool:
        calls.append(image)
        return True

    report = preflight.check([_manifest("graph")], docker_ok=True, image_ok=image_ok)

    assert report.ready is True
    assert calls == []
    assert report.capabilities == {}


def test_an_unknown_capability_is_not_silently_ignored() -> None:
    report = preflight.check(
        [_manifest("typo", requires=("dockre",))], docker_ok=True, image_ok=lambda _: True
    )

    assert report.blocked == ["typo"]
    assert "unknown capability" in report.pipelines["typo"].reasons["dockre"]


def test_the_refusal_names_the_missing_capability_and_the_flag() -> None:
    report = preflight.check(
        [_manifest("ports", requires=("docker:port_service_host_image",))],
        docker_ok=True,
        image_ok=lambda _: False,
    )

    message = str(preflight.CapabilityError(report))

    assert "ports" in message
    assert "port_service_host_image" in message
    assert "--allow-degraded" in message


def test_every_docker_dependent_pipeline_declares_a_capability() -> None:
    """A parity check, so a new Docker call site cannot go undeclared.

    The preflight is only as good as the declarations.  This walks the real tree:
    every pipeline that so much as imports the container runner must have said,
    in its manifest, which capability that dependency corresponds to.
    """
    registry = Registry.discover()
    offenders: list[str] = []
    for name in registry.names():
        folder = PIPELINES / name
        sources = [
            path
            for path in folder.rglob("*.py")
            if "require_docker(" in path.read_text(encoding="utf-8", errors="replace")
            or "run_container(" in path.read_text(encoding="utf-8", errors="replace")
        ]
        if not sources:
            continue
        manifest = registry.get(name).manifest
        if not (manifest.requires or manifest.optional):
            offenders.append(name)

    assert offenders == [], (
        "pipelines use Docker but declare no capability: " + ", ".join(offenders)
    )


# --------------------------------------------------------------------------- #
# the runner refuses, and degrades only when told to
# --------------------------------------------------------------------------- #


class _Pipeline:
    def __init__(self, name: str, requires: tuple[str, ...]) -> None:
        self.manifest = _manifest(name, requires=requires)
        self.calls: list[str] = []

    def run(self, stage, context):
        self.calls.append(stage)
        return {"ok": True, "counts": {stage: 1}}


def _registry(*pipelines: _Pipeline) -> Registry:
    from service.recon_pipeline.platform.registry import Registration

    return Registry(
        [
            Registration(
                name=pipeline.manifest.name,
                manifest=pipeline.manifest,
                pipeline=pipeline,
                module=object(),
            )
            for pipeline in pipelines
        ]
    )


def test_the_runner_refuses_to_start_without_a_required_capability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        preflight,
        "resolve",
        lambda name, **kwargs: preflight.Capability(name, False, "not built", "image"),
    )
    pipeline = _Pipeline("ports", ("docker:port_service_host_image",))
    runner = Runner(registry=_registry(pipeline), output_root=tmp_path)

    with pytest.raises(preflight.CapabilityError):
        runner.run("acme.test")

    assert pipeline.calls == []
    # Nothing was created: a refused run leaves no half-run to mistake for one.
    assert not (tmp_path / "runs").exists()


def test_a_degraded_run_skips_the_blocked_pipeline_and_records_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        preflight,
        "resolve",
        lambda name, **kwargs: preflight.Capability(name, False, "not built", "image"),
    )

    class _Graph(_Pipeline):
        pass

    blocked = _Pipeline("ports", ("docker:port_service_host_image",))
    graph = _Graph("graph", ())
    runner = Runner(registry=_registry(blocked, graph), output_root=tmp_path)

    result = runner.run("acme.test", allow_degraded=True)

    assert blocked.calls == []
    assert graph.calls == ["collect"]  # only the manifest's declared stages
    skipped = [outcome for outcome in result.outcomes if outcome.skipped]
    assert [outcome.pipeline for outcome in skipped] == ["ports"]
    assert "missing capability" in skipped[0].skipped
    assert result.preflight["degraded_allowed"] is True
    assert result.preflight["blocked"] == ["ports"]
