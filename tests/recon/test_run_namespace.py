"""Tests for the run namespace: artifacts, manifest, baseline, latest pointer.

The acceptance this pins: two consecutive runs of one target write into two
directories, neither overwriting the other; ``latest.json`` resolves to the newer
one; the graph reads this run's sibling artifacts when they are there and falls
back to the fixed folders only when they are not.
"""

from __future__ import annotations

import json
from pathlib import Path

from service.recon_pipeline.pipelines.graph_normalize.contract import (
    GraphNormalizePipeline,
)
from service.recon_pipeline.platform.contract import Manifest, RunContext, Stage
from service.recon_pipeline.platform.registry import Registration, Registry
from service.recon_pipeline.platform.runner import (
    ARTIFACTS_DIRNAME,
    BASELINE_FILE,
    LATEST_FILE,
    MANIFEST_FILE,
    Runner,
)

APEX = "acme.test"


class _Writer:
    """A pipeline that writes one artifact under the run root, as the real ones do."""

    def __init__(self, name: str) -> None:
        self.manifest = Manifest(
            name=name, title=name, asset_types=("x",), stages=(Stage("write"),)
        )
        self.runs: list[str] = []

    def run(self, stage: str, context: RunContext) -> dict:
        target = context.artifact_output(self.manifest.name, "output")
        assert target is not None, "a platform run must supply a run-scoped root"
        target.mkdir(parents=True, exist_ok=True)
        (target / "artifact.txt").write_text(context.target, encoding="utf-8")
        self.runs.append(str(target))
        return {"ok": True, "counts": {"written": 1}}


def _registry(*pipelines) -> Registry:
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


def test_two_runs_do_not_share_a_directory(tmp_path: Path) -> None:
    pipeline = _Writer("url_endpoint")
    runner = Runner(registry=_registry(pipeline), output_root=tmp_path)

    first = runner.run(APEX)
    second = runner.run(APEX)

    assert first.run_dir != second.run_dir
    assert first.run_dir.is_dir() and second.run_dir.is_dir()
    assert len(pipeline.runs) == 2
    for run_dir in (first.run_dir, second.run_dir):
        artifact = run_dir / ARTIFACTS_DIRNAME / "url_endpoint" / "output" / "artifact.txt"
        assert artifact.read_text(encoding="utf-8") == APEX


def test_each_run_writes_a_manifest_a_baseline_and_the_latest_pointer(tmp_path: Path) -> None:
    pipeline = _Writer("url_endpoint")
    runner = Runner(registry=_registry(pipeline), output_root=tmp_path)

    first = runner.run(APEX)
    second = runner.run(APEX)

    manifest = json.loads((second.run_dir / MANIFEST_FILE).read_text(encoding="utf-8"))
    assert manifest["target"] == APEX
    assert manifest["output_base"].endswith(ARTIFACTS_DIRNAME)
    assert manifest["pipelines"]["url_endpoint"]["files"] == 1
    assert manifest["stages"][0]["stage"] == "write"
    assert "git_revision" in manifest
    assert "preflight" in manifest

    baseline = json.loads((second.run_dir / BASELINE_FILE).read_text(encoding="utf-8"))
    assert baseline["target"] == APEX
    assert baseline["stage_counts"]["url_endpoint:write"] == {"written": 1}

    # One pointer per target, naming the *newer* run.
    latest_path = second.run_dir.parent / LATEST_FILE
    latest = json.loads(latest_path.read_text(encoding="utf-8"))
    assert latest["run"] == second.run_dir.name
    assert latest["run"] != first.run_dir.name


def test_the_graph_prefers_this_runs_sibling_artifacts(tmp_path: Path) -> None:
    artifacts = tmp_path / "artifacts"
    (artifacts / "subdomain_domain_wildcards" / "output").mkdir(parents=True)
    context = RunContext(target=APEX, artifacts_dir=artifacts)

    resolved = GraphNormalizePipeline._dir_options(context)

    assert resolved["names_dir"] == artifacts / "subdomain_domain_wildcards"
    # A sibling that did not write this run keeps its fixed default: reading
    # nothing at all would look like "there are no ports", not "ports was skipped".
    assert "ports_dir" not in resolved


def test_an_operator_supplied_directory_still_wins(tmp_path: Path) -> None:
    artifacts = tmp_path / "artifacts"
    (artifacts / "subdomain_domain_wildcards" / "output").mkdir(parents=True)
    context = RunContext(
        target=APEX,
        artifacts_dir=artifacts,
        options={"names_dir": str(tmp_path / "elsewhere")},
    )

    resolved = GraphNormalizePipeline._dir_options(context)

    assert resolved["names_dir"] == tmp_path / "elsewhere"


def test_the_names_pipeline_forwards_run_scoped_stage_dirs(
    tmp_path: Path, monkeypatch
) -> None:
    """The union artifact and each stage's own output follow the run root."""
    from types import SimpleNamespace

    from service.recon_pipeline.pipelines.subdomain_domain_wildcards import (
        main as names_main,
    )

    seen: dict[str, object] = {}

    def fake_passive(target, *, timeout=0, output_dir=None, **kwargs):
        seen["passive"] = output_dir
        return SimpleNamespace(ok=True, seconds=0.0, counts={}, outputs={})

    monkeypatch.setattr(names_main, "run_passive_stage", fake_passive)
    base = tmp_path / "artifacts" / "subdomain_domain_wildcards"
    names_main.run_pipeline(
        APEX,
        stages=["passive"],
        output_dir=base / "output",
        stage_dirs={"passive": base / "passive" / "output"},
        timeout=1,
    )

    assert seen["passive"] == base / "passive" / "output"
    assert (base / "output" / "live_hosts.txt").is_file()


def test_artifacts_outside_a_run_context_keep_the_fixed_folder() -> None:
    context = RunContext(target=APEX)

    assert context.artifact_base("url_endpoint") is None
    assert context.artifact_output("url_endpoint", "output") is None
