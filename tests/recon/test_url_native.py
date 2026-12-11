"""Tests for the native URL validator and the Docker→native backend choice.

Hermetic: the transport's ``fetch`` is injected, so no socket is opened.  What is
pinned:

* one line per URL, in the shape the single parser already reads;
* a transport failure becomes an unreachable row, never a guess;
* ``auto`` falls back only when Docker is genuinely unusable, and the artifact
  names the backend that measured;
* an explicit ``docker`` never falls back — a silent switch is the failure mode
  this whole item exists to remove.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from service.recon_pipeline.pipelines.url_endpoint import validate
from service.recon_pipeline.pipelines.url_endpoint.active import native, probe

APEX = "acme.test"
NOW = 1_800_000_000.0


def _response(url: str, *, status: int | None = 200, error: str | None = None):
    from service.recon_pipeline.platform.stealth.transport import Response

    return Response(
        url=url,
        status=status,
        headers={"Content-Type": "text/html", "Server": "nginx"},
        error=error,
        transport="injected",
    )


def test_one_line_per_url_with_the_httpx_shape() -> None:
    urls = [f"https://www.{APEX}/a", f"https://www.{APEX}/b"]
    result = native.probe(
        urls, fetch=lambda url: _response(url, status=404 if url.endswith("/b") else 200)
    )

    assert result.ok is True
    assert [line["input"] for line in result.lines] == urls
    assert result.lines[0]["status_code"] == 200
    assert result.lines[1]["status_code"] == 404
    assert result.lines[0]["webserver"] == "nginx"
    assert result.tool.startswith("native:")

    # The same parser the Docker path uses reads it, with no special case.
    records = validate.parse_httpx_jsonl(
        result.stdout(), requested=urls, validated_at="2026-12-12T00:00:00+00:00"
    )
    assert [record.state for record in records] == [
        validate.STATE_VERIFIED,
        validate.STATE_DEAD,
    ]
    assert records[0].tool.startswith("native:")


def test_a_transport_failure_is_unreachable_not_invented() -> None:
    url = f"https://www.{APEX}/a"
    result = native.probe(urls=[url], fetch=lambda _: _response(url, status=None, error="timeout"))

    record = validate.parse_httpx_jsonl(
        result.stdout(), requested=[url], validated_at="2026-12-12T00:00:00+00:00"
    )[0]

    assert result.lines[0]["failed"] is True
    assert record.state == validate.STATE_UNREACHABLE
    assert record.error == "timeout"


def test_auto_falls_back_to_native_when_the_image_is_missing(tmp_path: Path, monkeypatch) -> None:
    url = f"https://www.{APEX}/a"
    monkeypatch.setattr(probe, "docker_ready", lambda image: False)
    monkeypatch.setattr(
        native,
        "probe",
        lambda urls, **kwargs: native.NativeProbe(
            lines=[native._line(urls[0], _response(urls[0]), "native:injected")],
            tool="native:injected",
        ),
    )

    outcome = probe.probe([url], output_dir=tmp_path, suffix="t-")

    assert outcome.backend == "native"
    assert outcome.ok is True
    assert outcome.fallback and "not usable" in outcome.fallback
    assert (tmp_path / "t-native.jsonl").is_file()


def test_an_explicit_docker_backend_never_falls_back(tmp_path: Path, monkeypatch) -> None:
    url = f"https://www.{APEX}/a"
    monkeypatch.setattr(probe, "docker_ready", lambda image: True)
    monkeypatch.setattr(probe, "require_docker", lambda: None)

    def missing(image: str = "") -> None:
        raise probe.ToolImageMissingError("image is not built")

    monkeypatch.setattr(probe, "ensure_image", missing)

    outcome = probe.probe([url], output_dir=tmp_path, suffix="t-", backend="docker")

    assert outcome.ok is False
    assert outcome.backend == "docker"
    assert "not built" in (outcome.error or "")
    assert not (tmp_path / "t-native.jsonl").exists()


def test_the_validation_stage_records_the_native_tool(tmp_path: Path, monkeypatch) -> None:
    url = f"https://www.{APEX}/a"
    monkeypatch.setattr(
        native,
        "probe",
        lambda urls, **kwargs: native.NativeProbe(
            lines=[native._line(urls[0], _response(urls[0]), "native:injected")],
            tool="native:injected",
        ),
    )

    report = validate.run_validate_stage(
        APEX, [url], output_dir=tmp_path, now=NOW, ttl=0, backend="native"
    )

    assert report.ok is True
    assert report.probe["backend"] == "native"
    record = validate.load_validations(tmp_path / validate.VALIDATIONS_FILE)[url]
    assert record.state == validate.STATE_VERIFIED
    assert record.tool == "native:injected"
