"""Tests for the handoff: receipt, plan order, and the engine's ability to load it.

The point of the receipt is that a run ends somewhere a *different system* can
start: the graph path, its counts, and the exact call that consumes it — no
guessing a directory, no second invocation.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from service.recon_pipeline.platform.graph.reader import JsonFileBackend
from service.recon_pipeline.platform.registry import Registration, Registry
from service.recon_pipeline.platform.runner import (
    ARTIFACTS_DIRNAME,
    HANDOFF_FILE,
    MANIFEST_FILE,
    Runner,
)
from service.vuln_engine.seed.from_graph import derive_surfaces

APEX = "acme.test"


class _GraphWriter:
    """Writes a minimal graph_state.json + report.json where the real stage does."""

    from service.recon_pipeline.platform.contract import Manifest, Stage

    manifest = Manifest(
        name="graph_normalize",
        title="graph",
        asset_types=("Correlation",),
        stages=(Stage("emit"),),
    )

    def run(self, stage: str, context):
        out = context.artifact_output("graph_normalize", "output")
        assert out is not None
        out.mkdir(parents=True, exist_ok=True)
        url = f"https://www.{APEX}/login?id=1"
        (out / "graph_state.json").write_text(
            json.dumps(
                {
                    "nodes": [
                        {
                            "id": f"domain:{APEX}",
                            "kind": "domain",
                            "identity": APEX,
                            "sources": ["platform:declared target"],
                            "trust": "declared",
                            "props": {"apex": True},
                        },
                        {
                            "id": f"url:{url}",
                            "kind": "url",
                            "identity": url,
                            "sources": ["url_endpoint:urls", "url_endpoint:validation"],
                            "trust": "observed",
                            "props": {
                                "validation_state": "verified",
                                "serving": True,
                                "validation_fresh": True,
                                "alive": True,
                                "http_status": 200,
                            },
                            "score": 85,
                        },
                        {
                            "id": "parameter:id",
                            "kind": "parameter",
                            "identity": "id",
                            "sources": ["url_endpoint:parameter-observations"],
                            "trust": "discovered",
                            "props": {"name": "id"},
                        },
                    ],
                    "edges": [
                        {
                            "id": "e1",
                            "type": "has_url",
                            "from": f"domain:{APEX}",
                            "to": f"url:{url}",
                            "sources": ["url_endpoint:urls"],
                            "props": {},
                        },
                        {
                            "id": "e2",
                            "type": "observed_parameter",
                            "from": f"url:{url}",
                            "to": "parameter:id",
                            "sources": ["url_endpoint:parameter-observations"],
                            "props": {"location": "query", "kind": "page"},
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        (out / "report.json").write_text(
            json.dumps({"counts": {"nodes": 2, "edges": 1, "url_validations": 1}}),
            encoding="utf-8",
        )
        return {"ok": True, "counts": {"nodes": 2}, "outputs": {"graph_state": str(out / "graph_state.json")}}


def _runner(tmp_path: Path) -> Runner:
    registry = Registry(
        [
            Registration(
                name="graph_normalize",
                manifest=_GraphWriter.manifest,
                pipeline=_GraphWriter(),
                module=object(),
            )
        ]
    )
    return Runner(registry=registry, output_root=tmp_path)


def test_the_run_writes_a_receipt_pointing_at_the_graph(tmp_path: Path) -> None:
    result = _runner(tmp_path).run(APEX)

    receipt = json.loads((result.run_dir / HANDOFF_FILE).read_text(encoding="utf-8"))
    assert receipt["ready"] is True
    assert Path(receipt["graph_state"]).is_file()
    assert Path(receipt["graph_state"]).is_absolute()
    assert receipt["counts"] == {"nodes": 2, "edges": 1, "url_validations": 1}
    assert receipt["next"]["seed"].endswith("derive_surfaces")
    assert "JsonFileBackend" in receipt["next"]["python"]

    manifest = json.loads((result.run_dir / MANIFEST_FILE).read_text(encoding="utf-8"))
    assert manifest["handoff"]["ready"] is True
    assert manifest["handoff"]["graph_state"] == receipt["graph_state"]


def test_a_run_without_a_graph_says_so_instead_of_lying(tmp_path: Path) -> None:
    class _NoGraph:
        from service.recon_pipeline.platform.contract import Manifest, Stage

        manifest = Manifest(
            name="url_endpoint",
            title="urls",
            asset_types=("URL",),
            stages=(Stage("passive"),),
        )

        def run(self, stage, context):
            return {"ok": True, "counts": {}}

    registry = Registry(
        [
            Registration(
                name="url_endpoint",
                manifest=_NoGraph.manifest,
                pipeline=_NoGraph(),
                module=object(),
            )
        ]
    )
    result = Runner(registry=registry, output_root=tmp_path).run(APEX)

    receipt = json.loads((result.run_dir / HANDOFF_FILE).read_text(encoding="utf-8"))
    assert receipt["ready"] is False
    assert "no graph_state.json" in receipt["missing"]


def test_the_default_plan_runs_the_graph_exactly_once_and_last() -> None:
    registry = Registry.discover()
    ordered = registry.ordered(registry.names())

    names = [registration.name for registration in ordered]
    assert names.count("graph_normalize") == 1
    assert names[-1] == "graph_normalize"
    # Every collector precedes it.
    assert names.index("graph_normalize") > max(
        names.index(name)
        for name in ("subdomain_domain_wildcards", "port_service_host", "url_endpoint")
    )


def test_the_engine_loads_the_produced_graph_with_no_manual_steps(tmp_path: Path) -> None:
    result = _runner(tmp_path).run(APEX)
    receipt = json.loads((result.run_dir / HANDOFF_FILE).read_text(encoding="utf-8"))

    backend = JsonFileBackend(receipt["graph_state"])
    derived = derive_surfaces(backend, max_surfaces=10)

    assert derived.surfaces, "the receipt's graph must yield engine surfaces"
    assert any("login" in surface.url for surface in derived.surfaces)


def test_run_recon_ends_with_the_graph_stage(tmp_path: Path, monkeypatch) -> None:
    """The second orchestrator must produce the handoff artifact too."""
    import run_recon

    commands: list[list[str]] = []

    def fake_stream(command, log_path, env=None):
        commands.append(list(command))
        return 0

    monkeypatch.setattr(run_recon, "_run_streamed", fake_stream)
    monkeypatch.setattr(run_recon, "assemble", lambda *a, **k: tmp_path / "report.md")

    args = SimpleNamespace(
        skip_subdomain=True,
        skip_ports=True,
        skip_url=True,
        skip_asn=True,
        skip_cloud=True,
        stages="passive,active,permutation",
        verbose=False,
        until_converged=False,
    )
    code, _path = run_recon._engage(APEX, args, "20260101_000000")

    assert code == 0
    assert len(commands) == 1
    assert run_recon.GRAPH_MODULE in commands[0]
    assert commands[0][-2:] == ["-t", APEX]
