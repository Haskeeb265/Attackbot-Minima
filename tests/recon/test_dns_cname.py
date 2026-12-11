"""Tests for the Docker-free CNAME observation and the cloud harvest that reads it.

The gap these pin: ``records.jsonl`` needs the names image, so with the image
missing no CNAME was recorded anywhere, and the cloud pipeline's dangling-CNAME
finding could never fire.  The observation path must work with an injected
resolver (no network in tests), write both answers and failures, and produce
candidates the cloud stage treats as CNAME-claimed rather than derived.
"""

from __future__ import annotations

import json
from pathlib import Path

from service.recon_pipeline.pipelines.cloud_resource import seeds
from service.recon_pipeline.pipelines.subdomain_domain_wildcards.active import cname
from service.recon_pipeline.pipelines.subdomain_domain_wildcards.active.resolvers import (
    QueryOutcome,
)

APEX = "acme.test"
BUCKET_HOST = "acme-docs.s3.amazonaws.com"


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_an_answer_is_recorded_as_a_normalised_cname(tmp_path: Path) -> None:
    def query(address: str, host: str, record_type: str = "A", *, timeout: float = 5.0):
        assert record_type == "CNAME"
        return QueryOutcome(answers=frozenset({f"{BUCKET_HOST}."}))

    result = cname.observe(
        [f"static.{APEX}"], output_dir=tmp_path, resolvers=["1.1.1.1"], query=query
    )

    assert result.ok is True
    assert result.observed == 1
    assert result.unanswered == 0
    rows = _rows(tmp_path / cname.OUTPUT_FILE)
    assert rows[0]["host"] == f"static.{APEX}"
    assert rows[0]["cname"] == BUCKET_HOST
    assert rows[0]["state"] == "observed"


def test_a_failure_is_recorded_with_its_reason_and_is_not_a_cname(tmp_path: Path) -> None:
    result = cname.observe(
        [f"www.{APEX}"],
        output_dir=tmp_path,
        resolvers=["1.1.1.1"],
        query=lambda *a, **k: QueryOutcome(error="nxdomain"),
    )

    row = _rows(tmp_path / cname.OUTPUT_FILE)[0]
    assert result.unanswered == 1
    assert row["state"] == "unanswered"
    assert row["error"] == "nxdomain"
    assert "cname" not in row


def test_hosts_whose_cname_is_already_known_are_not_asked_again(tmp_path: Path) -> None:
    asked: list[str] = []

    def query(address: str, host: str, record_type: str = "A", *, timeout: float = 5.0):
        asked.append(host)
        return QueryOutcome(answers=frozenset({BUCKET_HOST}))

    result = cname.observe(
        [f"static.{APEX}", f"other.{APEX}"],
        output_dir=tmp_path,
        resolvers=["1.1.1.1"],
        known=[f"static.{APEX}"],
        query=query,
    )

    assert asked == [f"other.{APEX}"]
    assert result.skipped_known == 1


def test_no_resolver_is_a_loud_failure_not_a_silent_zero(tmp_path: Path) -> None:
    result = cname.observe([f"static.{APEX}"], output_dir=tmp_path, resolvers=[])

    assert result.ok is False
    assert "no validated resolver" in result.error
    assert result.observed == 0


def test_the_cloud_harvest_reads_cname_observations_as_claims(tmp_path: Path) -> None:
    names = tmp_path / "names"
    (names / "active" / "output").mkdir(parents=True)
    (names / "active" / "output" / "cname_records.jsonl").write_text(
        json.dumps(
            {
                "host": f"static.{APEX}",
                "cname": BUCKET_HOST,
                "state": "observed",
                "resolver": "1.1.1.1",
                "observed_at": "2026-12-12T00:00:00+00:00",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    candidates, counts, _states = seeds.harvest(
        APEX,
        output_dir=tmp_path / "harvest",
        names_dir=names,
        urls_dir=tmp_path / "urls",
        max_derived=0,
    )

    assert counts["cname_observations"] == 1
    claimed = [item for item in candidates if "cname" in item.origins]
    assert [(item.provider, item.name) for item in claimed] == [("s3", "acme-docs")]
    assert f"static.{APEX}" in (claimed[0].claimants or [])
